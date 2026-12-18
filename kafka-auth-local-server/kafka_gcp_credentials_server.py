# -*- coding: utf-8 -*-
# Copyright 2022 Google LLC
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

import base64
import binascii
import datetime
import hmac
import http.server
import json
import google.auth
import google.auth.transport.urllib3
import os
import urllib.parse
import urllib3


_credentials, _project = google.auth.default(
    scopes=['https://www.googleapis.com/auth/cloud-platform']
)
_http_client = urllib3.PoolManager()


def valid_credentials():
  if not _credentials.valid:
    _credentials.refresh(google.auth.transport.urllib3.Request(_http_client))
  return _credentials


_HEADER = json.dumps(dict(typ='JWT', alg='GOOG_OAUTH2_TOKEN'))


def get_jwt(creds):
  subject = os.environ.get('GOOGLE_MANAGED_KAFKA_AUTH_PRINCIPAL')
  if not subject:
      subject = getattr(creds, 'service_account_email', None)
  if not subject:
      raise ValueError(
          'Unable to determine principal for credentials. Please set the '
          'GOOGLE_MANAGED_KAFKA_AUTH_PRINCIPAL environment variable'
      )
  return json.dumps(
      dict(
          exp=creds.expiry.replace(tzinfo=datetime.timezone.utc).timestamp(),
          iss='Google',
          iat=datetime.datetime.now(datetime.timezone.utc).timestamp(),
          sub=subject,
      )
  )


def b64_encode(source):
  return (
      base64.urlsafe_b64encode(source.encode('utf-8'))
      .decode('utf-8')
      .rstrip('=')
  )


def get_kafka_access_token(creds):
  return '.'.join(
      [b64_encode(_HEADER), b64_encode(get_jwt(creds)), b64_encode(creds.token)]
  )


def build_message():
  creds = valid_credentials()
  expiry_seconds = (
      creds.expiry.replace(tzinfo=datetime.timezone.utc) - datetime.datetime.now(datetime.timezone.utc)
  ).total_seconds()
  return json.dumps(
      dict(
          access_token=get_kafka_access_token(creds),
          token_type='Bearer',
          expires_in=expiry_seconds,
      )
  )


_HOST = 'localhost'
_PORT = 14293
_ALLOWED_HOSTS = frozenset(
    f'{host}:{_PORT}' for host in ('localhost', '127.0.0.1', '[::1]')
)
_MAX_BODY_BYTES = 64 * 1024
# Optional shared secret. When set, clients must send it as the OAuth client
# secret (for example `sasl.oauthbearer.client.secret`).
_CLIENT_SECRET_ENV = 'GOOGLE_MANAGED_KAFKA_AUTH_LOCAL_SERVER_CLIENT_SECRET'


def _client_secret_from_basic_auth(header):
  """Returns the client secret from an HTTP Basic Authorization header."""
  if not header:
    return None
  scheme, _, encoded = header.partition(' ')
  if scheme.lower() != 'basic':
    return None
  try:
    decoded = base64.b64decode(encoded.strip(), validate=True).decode('utf-8')
  except (binascii.Error, UnicodeDecodeError):
    return None
  _, sep, secret = decoded.partition(':')
  return secret if sep else None


class AuthHandler(http.server.BaseHTTPRequestHandler):
  """Handles OAuth client credentials token requests from Kafka clients.

  Kafka OAUTHBEARER clients (the Java OAuthBearerLoginCallbackHandler and
  librdkafka's OIDC method) POST a client credentials grant to the token
  endpoint. Only that request shape is served, and only when addressed to the
  loopback host, so the token is not handed out to arbitrary requests.
  """

  def _reject(self, code):
    self.send_response(code)
    if code == 405:
      self.send_header('Allow', 'POST')
    self.send_header('Content-Length', '0')
    self.end_headers()

  def _request_error(self):
    """Returns an HTTP error code if the request must be rejected."""
    hosts = self.headers.get_all('Host')
    if (not hosts or len(hosts) != 1 or
        hosts[0].strip().lower() not in _ALLOWED_HOSTS):
      return 403
    # Check the raw request-target because BaseHTTPRequestHandler collapses
    # leading '//' to '/' (gh-87389).
    request_parts = self.requestline.split()
    if self.path != '/' or len(request_parts) < 2 or request_parts[1] != '/':
      return 404
    # Browsers attach these headers; legitimate Kafka clients do not.
    if 'Origin' in self.headers or 'Sec-Fetch-Site' in self.headers:
      return 403
    if 'Transfer-Encoding' in self.headers:
      return 400
    content_types = self.headers.get_all('Content-Type') or []
    if len(content_types) > 1:
      return 400
    if content_types and (content_types[0].split(';')[0].strip().lower()
                          != 'application/x-www-form-urlencoded'):
      return 400
    content_lengths = self.headers.get_all('Content-Length') or []
    if len(content_lengths) > 1:
      return 400
    try:
      length = int(content_lengths[0]) if content_lengths else 0
    except ValueError:
      return 400
    if length < 0 or length > _MAX_BODY_BYTES:
      return 400
    body = self.rfile.read(length).decode('utf-8', errors='replace')
    form = urllib.parse.parse_qs(body)
    if form.get('grant_type') != ['client_credentials']:
      return 400
    expected_secret = os.environ.get(_CLIENT_SECRET_ENV)
    if expected_secret:
      auth_headers = self.headers.get_all('Authorization') or []
      if len(auth_headers) > 1:
        return 401
      secret = (
          _client_secret_from_basic_auth(auth_headers[0])
          if auth_headers else None
      )
      if secret is None:
        secrets = form.get('client_secret')
        secret = secrets[0] if secrets and len(secrets) == 1 else None
      if secret is None or not hmac.compare_digest(
          secret.encode('utf-8'), expected_secret.encode('utf-8')):
        return 401
    return None

  def do_GET(self):
    """Rejects GET requests; token requests must use POST."""
    self._reject(405)

  def do_POST(self):
    """Handles OAuth client credentials token requests."""
    error = self._request_error()
    if error:
      self._reject(error)
      return
    message = build_message().encode('utf-8')
    self.send_response(200)
    self.send_header('Content-type', 'application/json')
    self.send_header('Cache-Control', 'no-store')
    self.send_header('Content-Length', str(len(message)))
    self.end_headers()
    self.wfile.write(message)


def run_server():
  server_address = (_HOST, _PORT)
  server = http.server.ThreadingHTTPServer(server_address, AuthHandler)
  print(
      'Serving on localhost:14293. This is not accessible outside of the '
      'current machine.'
  )
  server.serve_forever()


if __name__ == '__main__':
  run_server()
