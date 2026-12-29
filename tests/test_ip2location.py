import unittest
from argparse import Namespace
from configparser import ConfigParser
from unittest import mock

import httpx

from parsedmarc import utils
from parsedmarc.cli import ConfigurationError, _parse_config

PAYLOAD = {
    "ip": "8.8.8.8",
    "country_code": "US",
    "country_name": "United States of America",
    "region_name": "California",
    "city_name": "Mountain View",
    "latitude": 37.38605,
    "longitude": -122.08385,
    "zip_code": "94043",
    "time_zone": "-08:00",
    "asn": "15169",
    "as": "Google LLC",
    "is_proxy": False,
}


def response(status=200, payload=None):
    return httpx.Response(
        status,
        json=PAYLOAD if payload is None else payload,
        request=httpx.Request("GET", "https://api.ip2location.io/"),
    )


class TestIP2Location(unittest.TestCase):
    def setUp(self):
        self.worker = utils._get_ip_worker_state()
        utils._IPINFO_API_TOKEN = None
        utils.configure_ip2location_api(False)

    def tearDown(self):
        utils._set_ip_worker_state(*self.worker)

    def test_disabled_by_default(self):
        with mock.patch.object(utils.httpx, "get") as get:
            self.assertIsNone(utils._ip2location_api_lookup("8.8.8.8"))
        get.assert_not_called()

    def test_keyless_lookup(self):
        utils.configure_ip2location_api(True)
        with mock.patch.object(utils.httpx, "get", return_value=response()) as get:
            record = utils.get_ip_address_db_record("8.8.8.8")
        self.assertEqual(
            record,
            {
                "country": "US",
                "asn": 15169,
                "as_name": "Google LLC",
                "as_domain": None,
            },
        )
        self.assertEqual(get.call_args.args[0], "https://api.ip2location.io/")
        self.assertEqual(get.call_args.kwargs["params"], {"ip": "8.8.8.8"})
        self.assertNotIn("Authorization", get.call_args.kwargs["headers"])

    def test_optional_key(self):
        utils.configure_ip2location_api(True, "test-key")
        with mock.patch.object(utils.httpx, "get", return_value=response()) as get:
            utils._ip2location_api_lookup("2001:4860:4860::8888")
        self.assertEqual(
            get.call_args.kwargs["headers"]["Authorization"], "Bearer test-key"
        )

    def test_failures_fall_back(self):
        db = {"country": {"iso_code": "AU"}}
        reader = mock.Mock()
        reader.get.return_value = db
        failures = [
            response(400, {"error": {"error_code": 10001}}),
            response(401, {}),
            response(429, {}),
            response(200, ["unexpected"]),
            response(200, {"country_code": "-", "asn": "-"}),
            httpx.ConnectError("offline"),
        ]
        for failure in failures:
            with self.subTest(failure=str(failure)):
                utils.configure_ip2location_api(True)
                patcher = (
                    mock.patch.object(utils.httpx, "get", side_effect=failure)
                    if isinstance(failure, Exception)
                    else mock.patch.object(utils.httpx, "get", return_value=failure)
                )
                with (
                    patcher,
                    mock.patch.object(
                        utils, "_get_ip_database_path", return_value="test.mmdb"
                    ),
                    mock.patch.object(
                        utils.maxminddb, "open_database", return_value=reader
                    ),
                ):
                    record = utils.get_ip_address_db_record("8.8.8.8")
                self.assertEqual(record["country"], "AU")

    def test_rate_limit_stops_further_requests(self):
        utils.configure_ip2location_api(True)
        with mock.patch.object(
            utils.httpx, "get", return_value=response(429, {})
        ) as get:
            utils._ip2location_api_lookup("8.8.8.8")
            utils._ip2location_api_lookup("1.1.1.1")
        self.assertEqual(get.call_count, 1)

    def test_worker_state(self):
        for key in (None, "test-key"):
            utils.configure_ip2location_api(True, key)
            state = utils._get_ip_worker_state()
            utils.configure_ip2location_api(False)
            utils._set_ip_worker_state(*state)
            self.assertTrue(utils._IP2LOCATION_API_ENABLED)
            self.assertEqual(utils._IP2LOCATION_API_KEY, key)
        utils._set_ip_worker_state(None, None)
        self.assertFalse(utils._IP2LOCATION_API_ENABLED)

    def test_config(self):
        config = ConfigParser(interpolation=None)
        config.read_dict(
            {
                "general": {
                    "ip2location_api": "true",
                    "ip2location_api_key": "test-key",
                }
            }
        )
        opts = Namespace()
        _parse_config(config, opts)
        self.assertTrue(opts.ip2location_api)
        self.assertEqual(opts.ip2location_api_key, "test-key")

        config.set("general", "ip2location_api", "invalid")
        with self.assertRaises(ConfigurationError):
            _parse_config(config, Namespace())
