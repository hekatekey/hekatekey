import { CfnOutput, Duration, RemovalPolicy, Stack, StackProps } from 'aws-cdk-lib';
import * as budgets from 'aws-cdk-lib/aws-budgets';
import * as s3 from 'aws-cdk-lib/aws-s3';
import { Construct } from 'constructs';

export interface AccountStackProps extends StackProps {
  /** Address that receives the budget alerts (passed as context, never committed). */
  budgetEmail?: string;
}

/** Long-lived: survives `bench.sh destroy` so results and the budget stay. */
export class AccountStack extends Stack {
  readonly bucket: s3.Bucket;

  constructor(scope: Construct, id: string, props: AccountStackProps) {
    super(scope, id, props);

    this.bucket = new s3.Bucket(this, 'Results', {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      enforceSSL: true,
      objectOwnership: s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
      removalPolicy: RemovalPolicy.RETAIN,
      lifecycleRules: [
        { id: 'results', prefix: 'results/', expiration: Duration.days(90) },
        { id: 'artifacts', prefix: 'artifacts/', expiration: Duration.days(2) },
        { id: 'runtime', prefix: 'runtime/', expiration: Duration.days(1) },
        { id: 'multipart', abortIncompleteMultipartUploadAfter: Duration.days(1) },
      ],
    });

    if (!props.budgetEmail) throw new Error('context budgetEmail is required (bench.sh passes it)');
    const subscribers = [{ subscriptionType: 'EMAIL', address: props.budgetEmail }];
    new budgets.CfnBudget(this, 'Budget', {
      budget: {
        budgetName: 'hekatekey-monthly-20usd',
        budgetType: 'COST',
        timeUnit: 'MONTHLY',
        budgetLimit: { amount: 20, unit: 'USD' },
      },
      notificationsWithSubscribers: [
        { notification: { notificationType: 'ACTUAL', comparisonOperator: 'GREATER_THAN', threshold: 50, thresholdType: 'PERCENTAGE' }, subscribers },
        { notification: { notificationType: 'ACTUAL', comparisonOperator: 'GREATER_THAN', threshold: 100, thresholdType: 'PERCENTAGE' }, subscribers },
        { notification: { notificationType: 'FORECASTED', comparisonOperator: 'GREATER_THAN', threshold: 100, thresholdType: 'PERCENTAGE' }, subscribers },
      ],
    });

    new CfnOutput(this, 'BucketName', { value: this.bucket.bucketName });
  }
}
