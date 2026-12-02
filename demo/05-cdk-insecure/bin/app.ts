// SYNTHETIC TEST FIXTURE - intentionally insecure CDK app. Never deploy.
import * as cdk from "aws-cdk-lib";
import { InsecureStack } from "../lib/insecure-stack";

const app = new cdk.App();
new InsecureStack(app, "PocInsecureStack");
