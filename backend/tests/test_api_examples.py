import json
from urllib.parse import parse_qs, urlsplit

from wirequarry.api_reference import (
    errors_for, operations, render_reference, request_example, response_example, service_examples,
)
from wirequarry.main import app, create_app


def test_example_contracts():
    schema = app.openapi()
    samples = service_examples()
    keys = {f'{method} {path}' for method, path, _ in operations(schema)}
    assert set(samples) == keys | {'WS /sessions/{sid}/progress/ws'}
    for lang in ('tr', 'en'):
        html = render_reference(schema, lang, '')
        assert html.count('class="exchange"') == html.count('class="examples"') == len(samples)
        assert html.count('<pre>') == 2 * len(samples)
        assert '<session>' not in html and '&lt;session&gt;' in html
    for method, path, op in operations(schema):
        item = samples[f'{method} {path}']
        request = request_example(method, path, item)
        target = urlsplit(request.split()[1])
        assert '{' not in target.path and '}' not in target.path
        params = {v['name']: v for v in op.get('parameters', ()) if v['in'] == 'query'}
        supplied = set(parse_qs(target.query))
        assert {k for k, v in params.items() if v.get('required')} <= supplied <= params.keys(), path
        if method != 'GET':
            assert 'X-WireQuarry-Request: 1' in request
        media = op.get('requestBody', {}).get('content', {})
        assert ('body' in item) == ('application/json' in media), path
        if 'body' in item:
            assert json.loads(request.split('\n\n', 1)[1]) == item['body']
        if 'multipart/form-data' in media:
            assert 'name="file"' in request and 'boundary=sample' in request
        code = next(k for k in op['responses'] if k.startswith('2'))
        response = response_example(method, path, code, item)
        assert response.startswith('HTTP/1.1 ' + code)
        if code == '204':
            assert '\n' not in response and 'response' not in item
        elif 'media' in item:
            assert response.endswith('<binary>')
        elif path.endswith('/progress'):
            assert 'text/event-stream' in response and 'data: ' in response
        else:
            assert json.loads(response.split('\n\n', 1)[1]) == item['response']
        assert errors_for(method, path, op, item)


def test_example_bodies_match_models():
    from fastapi.routing import APIRoute
    from pydantic import TypeAdapter

    def expand(value):
        if isinstance(value, dict):
            return {k: expand(v) for k, v in value.items()}
        if isinstance(value, list):
            return [expand(i) for i in value]
        if isinstance(value, str) and value.startswith('<'):
            return 'a' * (64 if value in ('<selection_token>', '<file_sha256>') else 43)
        return value

    checked = set()
    samples = service_examples()
    def routes(router):
        for route in router.routes:
            if hasattr(route, 'original_router'):
                yield from routes(route.original_router)
            else:
                yield route

    for route in routes(app):
        if not isinstance(route, APIRoute) or not route.body_field:
            continue
        for method in route.methods:
            key = f'{method} {route.path}'
            if key in samples and 'body' in samples[key]:
                TypeAdapter(route.body_field.field_info.annotation).validate_python(expand(samples[key]['body']))
                checked.add(key)
    assert checked == {k for k, v in samples.items() if 'body' in v}


def test_sample_response_fields(tmp_path, capture):
    """Check documented projections against actual responses on disposable captures."""
    from conftest import LocalTestClient
    from test_import_service import upload, wait

    def compare(sample, actual, where):
        if isinstance(sample, dict):
            assert isinstance(actual, dict), where
            for key in sample:
                assert key in actual, (where, key)
                compare(sample[key], actual[key], where + '.' + key)
        elif isinstance(sample, list):
            assert isinstance(actual, list), where
            if sample and actual:
                compare(sample[0], actual[0], where + '[]')

    with LocalTestClient(create_app(tmp_path)) as client:
        for _ in range(2):
            sid = upload(client, capture)
            assert wait(client, sid)['status'] == 'ready'
        checked, failures = [], []
        for service, example in service_examples().items():
            method, path = service.split()
            if method != 'GET' or 'media' in example or path.endswith('/progress'):
                continue
            if path.startswith(('/auth/users/{', '/v1/cases/{', '/auth/captcha')):
                continue
            if path.endswith(('/reanalysis', '/scan', '/dns-evidence')):
                continue
            target = request_example(method, path, example).split()[1]
            response = client.get(target)
            if response.status_code != 200:
                failures.append((service, response.status_code))
                continue
            try:
                compare(example['response'], response.json(), service)
            except AssertionError as error:
                failures.append((service, str(error).splitlines()[0]))
            checked.append(service)
        assert not failures, str(failures)
        assert len(checked) >= 55


def test_import_and_graph_example_types():
    samples = service_examples()
    for route in ('GET /sessions/{sid}/status', 'GET /sessions/{sid}/progress',
                  'WS /sessions/{sid}/progress/ws'):
        assert 0 <= samples[route]['response']['progress'] <= 1
    assert isinstance(samples['GET /sessions/{sid}/flows/{flow_id}/tcp/graphs']['response']['downsampled'], list)


def test_case_write_examples(tmp_path, capture):
    from conftest import LocalTestClient
    from test_import_service import upload, wait

    with LocalTestClient(create_app(tmp_path)) as client:
        ids = [upload(client, capture) for _ in range(2)]
        assert all(wait(client, sid)['status'] == 'ready' for sid in ids)
        uri = '/v1/cases'
        for service, method, status in [('POST /v1/cases', client.post, 201), ('PUT /v1/cases/{cid}', client.put, 200)]:
            example = service_examples()[service]
            body = dict(example['body'], captures=[{'session_id': sid} for sid in ids])
            response = method(uri, json=body)
            assert response.status_code == status
            case = response.json()
            assert case['name'] == body['name']
            assert example['response'].keys() <= case.keys()
            uri = f"/v1/cases/{case['id']}"
            detail = client.get(uri).json()
            assert detail['role'] == 'owner'
            assert [item['session_id'] for item in detail['captures']] == ids
