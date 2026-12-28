#!/usr/bin/env node
import { App } from 'aws-cdk-lib';
import { AccountStack } from '../lib/account-stack';
import { RunStack } from '../lib/run-stack';

const app = new App();
const env = { account: process.env.CDK_DEFAULT_ACCOUNT, region: 'us-east-1' };

const account = new AccountStack(app, 'HekatekeyBenchAccount', {
  env,
  description: 'Persistent pieces of the benchmark: results bucket and the monthly cost budget.',
  budgetEmail: app.node.tryGetContext('budgetEmail'),
});

new RunStack(app, 'HekatekeyBenchRun', {
  env,
  description: 'Ephemeral benchmark run: VPC without NAT, target and load-generator instances. Destroyed after every run.',
  bucket: account.bucket,
  spot: app.node.tryGetContext('spot') !== 'false',
  targetType: app.node.tryGetContext('targetType') ?? 'c7g.xlarge',
  loadgenType: app.node.tryGetContext('loadgenType') ?? 'c7g.large',
});
