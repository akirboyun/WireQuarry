"""Read-only localhost MCP access to an explicitly authorized WireQuarry case."""
import argparse
import json
import os
import sys
from http.cookiejar import CookieJar
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request, build_opener


PROTOCOL = '2025-11-25'
READ_ONLY = {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False}
FIELDS = {'left': {'type': 'integer', 'minimum': 1}, 'right': {'type': 'integer', 'minimum': 1}}
TOOLS = [
    dict(name='case_summary', description='Read the capture list and observation points for the configured local case.',
         inputSchema={'type': 'object', 'properties': {}, 'additionalProperties': False}, annotations=READ_ONLY),
    dict(name='compare_captures', description='Read a bounded evidence-backed difference report for two captures in the configured case.',
         inputSchema={'type': 'object', 'properties': FIELDS, 'required': list(FIELDS), 'additionalProperties': False}, annotations=READ_ONLY),
]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_session(config):
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPCookieProcessor(CookieJar()))
    body = json.dumps(dict(username=config.username, password=config.password)).encode()
    request = Request(f'http://127.0.0.1:{config.port}/auth/login', data=body,
                      headers={'Content-Type': 'application/json', 'X-WireQuarry-Request': '1'})
    with opener.open(request, timeout=10) as response:
        account = json.load(response).get('account')
        if not account or account.get('must_change_password'):
            raise ValueError('A WireQuarry account with an active password is required.')
    return opener


def client(config, path):
    request = Request(f'http://127.0.0.1:{config.port}{path}',
                      headers={'Authorization': f'Bearer {config.token}', 'Accept': 'application/json'})
    if config.opener is None:
        config.opener = open_session(config)
    try:
        response = config.opener.open(request, timeout=120)
    except HTTPError as error:
        if error.code != 401:
            raise
        error.close()
        config.opener = open_session(config)
        response = config.opener.open(request, timeout=120)
    with response:
        return json.load(response)


def dispatch(message, config):
    method = message.get('method')
    if method == 'initialize':
        return dict(protocolVersion=PROTOCOL, capabilities={'tools': {}}, serverInfo={'name': 'wirequarry-case', 'version': '1.0'})
    if method == 'ping':
        return {}
    if method == 'tools/list':
        return {'tools': TOOLS}
    if method != 'tools/call':
        raise LookupError('Method not found')
    params = message.get('params', {})
    args = params.get('arguments', {})
    try:
        name = params.get('name')
        if name == 'case_summary' and args == {}:
            result = client(config, f'/v1/cases/{config.case}')
        elif name == 'compare_captures' and isinstance(args, dict) and set(args) == set(FIELDS) and all(
            type(value) is int and 1 <= value <= 2**63 - 1 for value in args.values()
        ):
            result = client(config, f'/v1/captures/{args["left"]}/compare/{args["right"]}?case_id={config.case}')
            for section in result['sections'].values():
                section['rows'] = section['rows'][:30]
        else:
            raise ValueError('Unknown tool or invalid arguments')
        return {'structuredContent': result, 'content': [{'type': 'text', 'text': json.dumps(result, ensure_ascii=False)}]}
    except (ValueError, TypeError, HTTPError, URLError, TimeoutError):
        return {'isError': True, 'content': [{'type': 'text', 'text': 'Check case access, capture IDs and the local WireQuarry service.'}]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765, metavar='PORT')
    parser.add_argument('--case', type=int, required=True)
    config = parser.parse_args()
    config.token = os.environ.get('WIREQUARRY_CASE_TOKEN', '').strip()
    config.username = os.environ.get('WIREQUARRY_ACCOUNT_USERNAME', '').strip()
    config.password = os.environ.get('WIREQUARRY_ACCOUNT_PASSWORD', '')
    config.opener = None
    if not config.token or not config.username or not config.password or config.case < 1 or not 1 <= config.port <= 65535:
        parser.error('Set the case ID, valid port, WIREQUARRY_CASE_TOKEN, WIREQUARRY_ACCOUNT_USERNAME and WIREQUARRY_ACCOUNT_PASSWORD.')
    for line in sys.stdin:
        response = {'jsonrpc': '2.0', 'id': None}
        try:
            message = json.loads(line)
            if not isinstance(message, dict) or message.get('jsonrpc') != '2.0':
                raise ValueError('Invalid request')
            if 'id' not in message:
                continue
            response['id'] = message['id']
            response['result'] = dispatch(message, config)
        except LookupError as error:
            response['error'] = {'code': -32601, 'message': str(error)}
        except (ValueError, AttributeError, TypeError):
            response['error'] = {'code': -32600, 'message': 'Invalid request'}
        print(json.dumps(response, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()
