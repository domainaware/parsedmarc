# -*- coding: utf-8 -*-

from __future__ import annotations

import json
from ssl import SSLContext, create_default_context
from typing import TYPE_CHECKING, Any

from kafka import KafkaProducer
from kafka.errors import UnknownTopicOrPartitionError

if TYPE_CHECKING:
    from kafka.errors import KafkaTimeoutError as _BootstrapError
else:
    try:
        # kafka-python < 3.0 raises this when the producer cannot bootstrap
        from kafka.errors import NoBrokersAvailable as _BootstrapError
    except ImportError:
        # kafka-python >= 3.0 removed NoBrokersAvailable; a failed bootstrap
        # raises KafkaTimeoutError instead
        from kafka.errors import KafkaTimeoutError as _BootstrapError

from parsedmarc import __version__
from parsedmarc.log import logger
from parsedmarc.utils import human_timestamp_to_datetime


class KafkaError(RuntimeError):
    """Raised when a Kafka error occurs"""


class KafkaClient(object):
    def __init__(
        self,
        kafka_hosts: list[str],
        *,
        ssl: bool | None = False,
        username: str | None = None,
        password: str | None = None,
        ssl_context: SSLContext | None = None,
    ):
        """
        Initializes the Kafka client
        Args:
            kafka_hosts (list): A list of Kafka hostnames
            (with optional port numbers)
            ssl (bool): Use a SSL/TLS connection
            username (str): An optional username
            password (str):  An optional password
            ssl_context (SSLContext): SSL context options

        Notes:
            ``ssl=True`` is implied when a username or password is
            supplied.

            When using Azure Event Hubs, the username is literally
            ``$ConnectionString``, and the password is the
            Azure Event Hub connection string.
        """
        config: dict[str, Any] = dict(
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            bootstrap_servers=kafka_hosts,
            client_id=f"parsedmarc-{__version__}",
        )
        if ssl or username or password:
            config["security_protocol"] = "SSL"
            config["ssl_context"] = ssl_context or create_default_context()
            if username or password:
                config["sasl_plain_username"] = username or ""
                config["sasl_plain_password"] = password or ""
        try:
            self.producer = KafkaProducer(**config)
        except _BootstrapError:
            raise KafkaError("No Kafka brokers available")

    def close(self):
        """Close the Kafka producer, releasing background threads and sockets."""
        self.producer.close()

    @staticmethod
    def strip_metadata(report: dict[str, Any]):
        """
        Duplicates org_name, org_email and report_id into JSON root
        and removes report_metadata key to bring it more in line
        with Elastic output.
        """
        report["org_name"] = report["report_metadata"]["org_name"]
        report["org_email"] = report["report_metadata"]["org_email"]
        report["report_id"] = report["report_metadata"]["report_id"]
        report.pop("report_metadata")

        return report

    @staticmethod
    def generate_date_range(report: dict[str, Any]):
        """
        Creates a date_range timestamp with format YYYY-MM-DDTHH:MM:SS
        based on begin and end dates for easier parsing in Kibana.

        Move to utils to avoid duplication w/ elastic?
        """

        metadata = report["report_metadata"]
        begin_date = human_timestamp_to_datetime(metadata["begin_date"])
        end_date = human_timestamp_to_datetime(metadata["end_date"])
        begin_date_human = begin_date.strftime("%Y-%m-%dT%H:%M:%S")
        end_date_human = end_date.strftime("%Y-%m-%dT%H:%M:%S")
        date_range = [begin_date_human, end_date_human]
        logger.debug(f"date_range is {date_range}")
        return date_range

    def save_aggregate_reports_to_kafka(
        self,
        aggregate_reports: dict[str, Any] | list[dict[str, Any]],
        aggregate_topic: str,
    ):
        """
        Saves aggregate DMARC reports to Kafka

        Args:
            aggregate_reports (list):  A list of aggregate report dictionaries
            to save to Kafka
            aggregate_topic (str): The name of the Kafka topic

        """
        if isinstance(aggregate_reports, dict):
            aggregate_reports = [aggregate_reports]

        if len(aggregate_reports) < 1:
            return

        for report in aggregate_reports:
            # Work on copies: the CLI passes the same report dict to every
            # output, so popping report_metadata or adding keys to the
            # caller's records would break the outputs that run after Kafka.
            report = dict(report)
            report["date_range"] = self.generate_date_range(report)
            report = self.strip_metadata(report)

            for record in report["records"]:
                slice = dict(record)
                slice["date_range"] = report["date_range"]
                slice["org_name"] = report["org_name"]
                slice["org_email"] = report["org_email"]
                slice["policy_published"] = report["policy_published"]
                slice["report_id"] = report["report_id"]
                logger.debug("Sending slice.")
                try:
                    logger.debug("Saving aggregate report to Kafka")
                    self.producer.send(aggregate_topic, slice)
                except UnknownTopicOrPartitionError:
                    raise KafkaError(
                        "Kafka error: Unknown topic or partition on broker"
                    )
                except Exception as e:
                    raise KafkaError(f"Kafka error: {e.__str__()}")
                try:
                    self.producer.flush()
                except Exception as e:
                    raise KafkaError(f"Kafka error: {e.__str__()}")

    def save_failure_reports_to_kafka(
        self,
        failure_reports: dict[str, Any] | list[dict[str, Any]],
        failure_topic: str,
    ):
        """
        Saves failure DMARC reports to Kafka, one message per report, so a
        large batch is far less likely to exceed Kafka's default 1MB
        message limit

        Mirrors ``save_aggregate_reports_to_kafka``'s per-slice send/flush
        shape (minus the aggregate-only ``strip_metadata``/date-range
        logic): failure reports carry message samples, so a batch sent as
        a single JSON array could easily exceed the broker's default max
        message size.

        Args:
            failure_reports (list):  A list of failure report dicts
            to save to Kafka
            failure_topic (str): The name of the Kafka topic

        """
        if isinstance(failure_reports, dict):
            failure_reports = [failure_reports]

        if len(failure_reports) < 1:
            return

        for report in failure_reports:
            try:
                logger.debug("Saving failure report to Kafka")
                self.producer.send(failure_topic, report)
            except UnknownTopicOrPartitionError:
                raise KafkaError("Kafka error: Unknown topic or partition on broker")
            except Exception as e:
                raise KafkaError(f"Kafka error: {e.__str__()}")
            try:
                self.producer.flush()
            except Exception as e:
                raise KafkaError(f"Kafka error: {e.__str__()}")

    # Backward-compatible alias
    save_forensic_reports_to_kafka = save_failure_reports_to_kafka

    def save_smtp_tls_reports_to_kafka(
        self,
        smtp_tls_reports: list[dict[str, Any]] | dict[str, Any],
        smtp_tls_topic: str,
    ):
        """
        Saves SMTP TLS reports to Kafka, one message per report, so a
        large batch is far less likely to exceed Kafka's default 1MB
        message limit

        Mirrors ``save_aggregate_reports_to_kafka``'s per-slice send/flush
        shape (minus the aggregate-only ``strip_metadata``/date-range
        logic).

        Args:
            smtp_tls_reports (list):  A list of SMTP TLS report dicts
            to save to Kafka
            smtp_tls_topic (str): The name of the Kafka topic

        """
        if isinstance(smtp_tls_reports, dict):
            smtp_tls_reports = [smtp_tls_reports]

        if len(smtp_tls_reports) < 1:
            return

        for report in smtp_tls_reports:
            try:
                logger.debug("Saving SMTP TLS report to Kafka")
                self.producer.send(smtp_tls_topic, report)
            except UnknownTopicOrPartitionError:
                raise KafkaError("Kafka error: Unknown topic or partition on broker")
            except Exception as e:
                raise KafkaError(f"Kafka error: {e.__str__()}")
            try:
                self.producer.flush()
            except Exception as e:
                raise KafkaError(f"Kafka error: {e.__str__()}")
