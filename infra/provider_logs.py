"""Every Lambda function a stack defines logs to a group with a retention — including the handlers CDK adds on its own
(BucketDeployment, the default-security-group restriction, auto-delete-objects), which take no log group from us.

Without one Lambda creates /aws/lambda/<function> on the first run, with no expiry: 2026-12-21 the live stacks had four
such groups (BucketDeployment 680 KB and growing per deploy). A LogGroup *named* /aws/lambda/<function> would collide
with the group Lambda already created and fail the update; pointing the function's LoggingConfig at a new group does
not. The handler roles carry AWSLambdaBasicExecutionRole, which already writes to any group — no IAM change."""

from aws_cdk import CfnResource, RemovalPolicy, Stack
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs

RETENTION = logs.RetentionDays.ONE_MONTH   # = the stations' own groups (infra/stack.py fn())


def _has_log_group(fn: CfnResource) -> bool:
    if isinstance(fn, lambda_.CfnFunction):   # an L2 Function given log_group= renders it here
        return fn.logging_config is not None
    return False   # a CustomResourceProvider handler is a bare CfnResource that never sets LoggingConfig (CDK 2.274)


def keep(stack: Stack) -> list[logs.LogGroup]:
    """Call last in the stack's constructor: a function added after this would be missed (the test synthesizes every
    stack and checks every function)."""
    bare = [c for c in stack.node.find_all() if isinstance(c, CfnResource)
            and c.cfn_resource_type == "AWS::Lambda::Function" and not _has_log_group(c)]
    out = []
    for fn in bare:
        group = logs.LogGroup(fn.node.scope, "Logs", retention=RETENTION, removal_policy=RemovalPolicy.DESTROY)
        fn.add_property_override("LoggingConfig", {"LogGroup": group.log_group_name})
        out.append(group)
    return out
