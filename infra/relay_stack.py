"""Egress relay: one Lambda per Region (infra/relay_names.py REGIONS) that fetches a registered feed the radar's own
egress cannot reach (radar.relay). The collector tries them in order (fetch.relay_get).

2026-11-30 probe: doonsec times out from ap-northeast-1 and answers elsewhere → the first relay, ap-east-1. 12-01 24 h
probe (five Regions): the Asian Regions fail in stretches; us-west-2 answered 98 %, eu-west-1 96 %, ap-east-1 50 % —
so us-west-2 first, eu-west-1, then ap-east-1. Replaces the third-party scraping service (Neo 2026-11-30: AWS only).

No function URL, no API, no VPC: the only way in is lambda:InvokeFunction, granted to the Tokyo collector's role. The
name is deterministic so the Tokyo stack can reference it without a cross-region export (as continuum_stack does)."""

from pathlib import Path

from aws_cdk import Duration, RemovalPolicy, Stack
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct
from relay_names import function_name

ROOT = Path(__file__).resolve().parents[1]


class RelayStack(Stack):
    def __init__(self, scope: Construct, cid: str, *, stage: str = "", **kw) -> None:
        super().__init__(scope, cid, **kw)
        lambda_.Function(
            self, "RelayFn", function_name=function_name(stage), runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.ARM_64, handler="radar.relay.handler",
            code=lambda_.Code.from_asset(str(ROOT / "build" / "lambda")), timeout=Duration.seconds(30), memory_size=256,
            # a feed fetch per call: a runaway caller cannot fan out (the collector calls it a few times an hour)
            reserved_concurrent_executions=4,
            log_group=logs.LogGroup(self, "RelayLogs", retention=logs.RetentionDays.ONE_MONTH,
                                    removal_policy=RemovalPolicy.DESTROY))
