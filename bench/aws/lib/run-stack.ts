import { CfnOutput, Stack, StackProps } from 'aws-cdk-lib';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as s3 from 'aws-cdk-lib/aws-s3';
import { Construct } from 'constructs';

export interface RunStackProps extends StackProps {
  bucket: s3.IBucket;
  spot: boolean;
  targetType: string;
  loadgenType: string;
}

/** Hard ceiling on any instance's life, whatever happens to the laptop running bench.sh. */
const SELF_TERMINATE_MINUTES = 180;

export class RunStack extends Stack {
  // Single deterministic AZ avoids AWS context lookups during offline synthesis.
  override get availabilityZones(): string[] {
    return [`${this.region}a`];
  }

  constructor(scope: Construct, id: string, props: RunStackProps) {
    super(scope, id, props);

    // Public subnet only, no NAT gateway: instances reach the internet (package
    // and image downloads, SSM, S3) through the internet gateway; nothing can
    // reach them, the security group has no rule open to the outside.
    const vpc = new ec2.Vpc(this, 'Vpc', {
      maxAzs: 1,
      natGateways: 0,
      subnetConfiguration: [{ name: 'public', subnetType: ec2.SubnetType.PUBLIC, cidrMask: 24 }],
    });

    const sg = new ec2.SecurityGroup(this, 'Sg', {
      vpc,
      description: 'Benchmark hosts: no inbound from outside; the load generator reaches the target on 8080',
      allowAllOutbound: true,
    });
    sg.addIngressRule(sg, ec2.Port.tcp(8080), 'load generator to target, inside this group only');

    const ssmPolicy = iam.ManagedPolicy.fromAwsManagedPolicyName('AmazonSSMManagedInstanceCore');
    const targetRole = new iam.Role(this, 'TargetRole', {
      assumedBy: new iam.ServicePrincipal('ec2.amazonaws.com'),
      managedPolicies: [ssmPolicy],
    });
    // Target fetches build artifacts, publishes runtime k6 config, and uploads results.
    targetRole.addToPolicy(new iam.PolicyStatement({
      actions: ['s3:GetObject'],
      resources: [props.bucket.arnForObjects('artifacts/*')],
    }));
    targetRole.addToPolicy(new iam.PolicyStatement({
      actions: ['s3:PutObject'],
      resources: [props.bucket.arnForObjects('results/*'), props.bucket.arnForObjects('runtime/*')],
    }));

    const loadgenRole = new iam.Role(this, 'LoadgenRole', {
      assumedBy: new iam.ServicePrincipal('ec2.amazonaws.com'),
      managedPolicies: [ssmPolicy],
    });
    // Load generator fetches harness + runtime config and uploads results only.
    loadgenRole.addToPolicy(new iam.PolicyStatement({
      actions: ['s3:GetObject'],
      resources: [props.bucket.arnForObjects('artifacts/*'), props.bucket.arnForObjects('runtime/*')],
    }));
    loadgenRole.addToPolicy(new iam.PolicyStatement({
      actions: ['s3:PutObject'],
      resources: [props.bucket.arnForObjects('results/*')],
    }));

    const userData = ec2.UserData.forLinux();
    userData.addCommands(
      `shutdown -h +${SELF_TERMINATE_MINUTES} "benchmark safety: self-terminating"`,
      'dnf install -y docker >/dev/null && systemctl enable --now docker',
    );

    const machineImage = ec2.MachineImage.latestAmazonLinux2023({ cpuType: ec2.AmazonLinuxCpuType.ARM_64 });
    const subnet = vpc.publicSubnets[0];

    const host = (name: string, type: string, gib: number, role: iam.Role) => {
      const lt = new ec2.LaunchTemplate(this, `${name}Lt`, {
        instanceType: new ec2.InstanceType(type),
        machineImage,
        role,
        userData,
        requireImdsv2: true,
        instanceInitiatedShutdownBehavior: ec2.InstanceInitiatedShutdownBehavior.TERMINATE,
        spotOptions: props.spot ? { requestType: ec2.SpotRequestType.ONE_TIME } : undefined,
        blockDevices: [{ deviceName: '/dev/xvda', volume: ec2.BlockDeviceVolume.ebs(gib, { volumeType: ec2.EbsDeviceVolumeType.GP3, encrypted: true }) }],
      });
      const instance = new ec2.CfnInstance(this, name, {
        launchTemplate: { launchTemplateId: lt.launchTemplateId, version: lt.latestVersionNumber },
        subnetId: subnet.subnetId,
        securityGroupIds: [sg.securityGroupId],
        tags: [{ key: 'Name', value: `hekatekey-bench-${name.toLowerCase()}` }],
      });
      instance.node.addDependency(subnet.internetConnectivityEstablished);
      new CfnOutput(this, `${name}Id`, { value: instance.ref });
      new CfnOutput(this, `${name}Ip`, { value: instance.attrPrivateIp });
      return instance;
    };

    host('Target', props.targetType, 30, targetRole);
    host('Loadgen', props.loadgenType, 16, loadgenRole);
  }
}
