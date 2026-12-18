# -*- coding: utf-8 -*-
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Tests for the local Kafka GCP credentials server request handling."""

import base64
import http.client
import http.server
import os
import threading
import unittest
from unittest import mock

with mock.patch('google.auth.default', return_value=(mock.Mock(), 'project')):
  import kafka_gcp_credentials_server as server_lib

_FORM = 'application/x-www-form-urlencoded'
_GRANT = 'grant_type=client_credentials&scope=kafka'


def _basic(client_id, secret):
  raw = f'{client_id}:{secret}'.encode('utf-8')
  return 'Basic ' + base64.b64encode(raw).decode('ascii')


class AuthHandlerTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    patcher = mock.patch.object(
        server_lib, 'build_message', return_value='{"access_token": "t"}')
    patcher.start()
    self.addCleanup(patcher.stop)
    self.server = http.server.ThreadingHTTPServer(
        ('127.0.0.1', 0), server_lib.AuthHandler)
    self.port = self.server.server_address[1]
    thread = threading.Thread(target=self.server.serve_forever, daemon=True)
    thread.start()
    self.addCleanup(self.server.server_close)
    self.addCleanup(self.server.shutdown)

  def _request(self, method='POST', path='/', body=_GRANT,
               host='localhost:14293', headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
    conn.putrequest(method, path, skip_host=True,
                    skip_accept_encoding=True)
    if host is not None:
      conn.putheader('Host', host)
    all_headers = {'Content-Type': _FORM}
    all_headers.update(headers or {})
    payload = body.encode('utf-8') if body is not None else b''
    all_headers.setdefault('Content-Length', str(len(payload)))
    for name, value in all_headers.items():
      if value is None:
        continue
      if isinstance(value, (list, tuple)):
        for item in value:
          conn.putheader(name, item)
      else:
        conn.putheader(name, value)
    conn.endheaders(payload)
    response = conn.getresponse()
    data = response.read()
    conn.close()
    return response.status, data

  def test_client_credentials_post_returns_token(self):
    for host in ('localhost:14293', '127.0.0.1:14293', '[::1]:14293'):
      with self.subTest(host=host):
        status, data = self._request(
            host=host, headers={'Authorization': _basic('admin', 'unused')})
        self.assertEqual(status, 200)
        self.assertIn(b'access_token', data)
    # Java's HttpAccessTokenRetriever does not always set Content-Type.
    status, data = self._request(headers={'Content-Type': None})
    self.assertEqual(status, 200)
    self.assertIn(b'access_token', data)

  def test_get_is_rejected(self):
    for path in ('/', '/any/path/at/all?x=1'):
      with self.subTest(path=path):
        status, data = self._request(method='GET', path=path, body=None)
        self.assertEqual(status, 405)
        self.assertNotIn(b'access_token', data)

  def test_unexpected_path_is_rejected(self):
    for path in ('/token', '/ssrf', '//', '/?q=1', '/./',
                 '/latest/meta-data/iam/creds'):
      with self.subTest(path=path):
        status, data = self._request(path=path)
        self.assertEqual(status, 404)
        self.assertNotIn(b'access_token', data)

  def test_unexpected_host_is_rejected(self):
    for host in ('attacker.example', 'attacker.example:14293',
                 '169.254.169.254', 'localhost:80', None):
      with self.subTest(host=host):
        status, _ = self._request(host=host)
        self.assertEqual(status, 403)
    status, _ = self._request(
        host=None, headers={'Host': ['localhost:14293', 'attacker.example']})
    self.assertEqual(status, 403)

  def test_browser_requests_are_rejected(self):
    for headers in ({'Origin': 'https://attacker.example'},
                    {'Origin': ''},
                    {'Sec-Fetch-Site': 'cross-site'}):
      with self.subTest(headers=headers):
        status, _ = self._request(headers=headers)
        self.assertEqual(status, 403)

  def test_non_token_request_shape_is_rejected(self):
    cases = (
        dict(body=''),
        dict(body='grant_type=password'),
        dict(body='{"grant_type": "client_credentials"}',
             headers={'Content-Type': 'application/json'}),
        dict(headers={'Content-Type': [_FORM, _FORM]}),
        dict(headers={'Transfer-Encoding': 'chunked'}),
        dict(headers={'Content-Length': [str(len(_GRANT)), str(len(_GRANT))]}),
        dict(headers={'Content-Length': str(server_lib._MAX_BODY_BYTES + 1)}),
    )
    for case in cases:
      with self.subTest(case=case):
        status, data = self._request(**case)
        self.assertEqual(status, 400)
        self.assertNotIn(b'access_token', data)

  def test_client_secret_enforced_when_configured(self):
    with mock.patch.dict(
        os.environ, {server_lib._CLIENT_SECRET_ENV: 's3+cret/=='}):
      status, _ = self._request(
          headers={'Authorization': _basic('admin', 'unused')})
      self.assertEqual(status, 401)
      status, _ = self._request()
      self.assertEqual(status, 401)
      status, _ = self._request(
          body=_GRANT + '&client_secret=s3%2Bcret%2F%3D%3D',
          headers={'Authorization': _basic('admin', 'wrong')})
      self.assertEqual(status, 401)
      status, _ = self._request(
          body=_GRANT + '&client_secret=s3%2Bcret%2F%3D%3D&client_secret=extra')
      self.assertEqual(status, 401)
      status, _ = self._request(
          headers={'Authorization': _basic('admin', 's3+cret/==')})
      self.assertEqual(status, 200)
      status, _ = self._request(
          body=_GRANT + '&client_secret=s3%2Bcret%2F%3D%3D')
      self.assertEqual(status, 200)


if __name__ == '__main__':
  unittest.main()
