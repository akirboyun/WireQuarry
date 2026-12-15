import json
from collections import defaultdict
from functools import lru_cache
from html import escape
from http import HTTPStatus
from pathlib import Path
from string import Template
from urllib.parse import urlencode

from .accounts import PUBLIC_PATHS
from .search_text import fold

DATA = Path(__file__).with_name('data')
GROUPS = {
    'account': ('Hesap ve oturum', 'Accounts and sessions'),
    'admin': ('Yönetim ve e-posta', 'Administration and email'),
    'capture': ('Yakalama yönetimi', 'Capture management'),
    'device': ('Cihazlar', 'Devices'),
    'traffic': ('Paket, akış ve web trafiği', 'Packets, flows, and web traffic'),
    'alerts': ('Alarmlar ve kütüphaneler', 'Alerts and libraries'),
    'sensitive': ('Hassas veriler', 'Sensitive data'),
    'analysis': ('Ağ ve protokol analizi', 'Network and protocol analysis'),
    'case': ('İncelemeler ve vakalar', 'Investigations and cases'),
}
LABELS = {
    'tr': {
        'subtitle': 'Kimlik doğrulama, istek alanları ve yanıtlar',
        'home': 'WireQuarry’ye dön',
        'search': 'Yol, yöntem veya servis ara',
        'find': 'Ara',
        'all': 'Tüm servisler',
        'count': 'servis',
        'auth': 'Oturum ve yetki',
        'access': 'Korumalı uç noktalara istek gönderirken oturum açmada verilen çerezi kullanın. Kullanıcılar kendi yakalamalarına, yönetici tüm yakalamalara erişebilir.',
        'writes': 'Oturum açma dahil, veri değiştiren istekler X-WireQuarry-Request: 1 başlığını ve gönderiliyorsa aynı kaynak Origin değerini kullanır.',
        'tokens': 'Vaka anahtarını Authorization: Bearer başlığında yalnız ilgili /v1 isteğinde, gerekiyorsa case_id ile gönderin.',
        'language': 'English',
        'inputs': 'Girdiler',
        'response': 'Yanıt',
        'no_inputs': 'Ek parametre yok.',
        'required': 'zorunlu',
        'body': 'İstek gövdesi',
        'empty': 'Aramanıza uyan bir servis bulunamadı.',
        'no_body': 'Yanıt gövdesi yok.',
        'schema': 'OpenAPI JSON şeması',
        'tour': 'API kılavuzu turu',
        'tour_search': 'HTTP yöntemi, istek yolu veya servisin amacıyla arayın.',
        'tour_access': 'Oturum çerezi ve hangi başlıkları göndereceğiniz için Oturum ve yetki bölümüne bakın.',
        'tour_contract': 'İstek alanlarını ve yanıtları servis kartında inceleyin. Örnekleri açarak istek ve yanıtı karşılaştırın. Hata koduyla arama yapabilirsiniz.',
        'example_note': 'Örneklerde sentetik veriler ve seçilmiş yanıt alanları gösterilir. &lt;…&gt; yer tutucularını kendi değerlerinizle değiştirin. Korumalı isteklerde oturum çerezini de gönderin. Hata listeleri yaygın durumları kapsar.',
        'protocol': 'Oturum çerezi ile bağlanır. İlerleme oranı 0 ile 1 arasındadır. 0,25 değeri %25 tamamlandığını gösterir.',
    },
    'en': {
        'subtitle': 'Authentication, request fields, and responses',
        'home': 'Back to WireQuarry',
        'search': 'Search by path, method, or purpose',
        'find': 'Search',
        'all': 'All services',
        'count': 'services',
        'auth': 'Sessions and permissions',
        'access': 'Send the session cookie from sign-in when calling protected endpoints. Regular users can access their own captures. Administrators can access all captures.',
        'writes': 'Use the X-WireQuarry-Request: 1 header for sign-in and state-changing requests. Send a same-origin Origin header when provided.',
        'tokens': 'Send a case key in the Authorization: Bearer header for the applicable /v1 request. Supply case_id where required.',
        'language': 'Türkçe',
        'inputs': 'Inputs',
        'response': 'Response',
        'no_inputs': 'No additional parameters.',
        'required': 'required',
        'body': 'Request body',
        'empty': 'No services match your search.',
        'no_body': 'No response body.',
        'schema': 'OpenAPI JSON schema',
        'tour': 'API reference tour',
        'tour_search': 'Search by HTTP method, request path, or service purpose.',
        'tour_access': 'See Sessions and permissions for the session cookie and request headers.',
        'tour_contract': 'Open a service card to review inputs and responses. Expand the examples to compare requests and responses. Search by error code to narrow the list.',
        'example_note': 'Examples use synthetic data and selected response fields. Replace &lt;…&gt; placeholders with your own values. Include the session cookie for protected requests. Errors cover common cases.',
        'protocol': 'Connect with the session cookie. JSON events report progress from 0 to 1. A value of 0.25 means 25% complete.',
    },
}
METHODS = {'get', 'post', 'put', 'patch', 'delete', 'head', 'options'}


@lru_cache(maxsize=1)
def reference_sources():
    catalogue = {}
    for line in (DATA / 'api-services.txt').read_text(encoding='utf-8').splitlines():
        if line and not line.startswith('#'):
            group, key, tr, en, response = line.split('|')
            catalogue[key] = (group, tr, en, response)
    html = Template((DATA / 'api-reference.html').read_text(encoding='utf-8'))
    return catalogue, html


def operations(schema):
    for path, methods in schema['paths'].items():
        for method, operation in methods.items():
            if method not in METHODS:
                continue
            yield method.upper(), path, operation


def body_fields(schema, definition):
    if ref := definition.get('$ref'):
        definition = schema.get('components', {}).get('schemas', {}).get(ref.rsplit('/', 1)[-1], {})
    return definition.get('properties', {}).keys()


def render_inputs(schema, operation, labels):
    fields = []
    for parameter in operation.get('parameters', []):
        name = escape(parameter['name'])
        attributes = [parameter['in']]
        if parameter.get('required'):
            attributes.append(labels['required'])
        if 'default' in parameter.get('schema', {}):
            attributes.append(f'={parameter["schema"]["default"]}')
        fields.append(f'<li><code>{name}</code> <span>{escape(" · ".join(attributes))}</span></li>')
    body = operation.get('requestBody', {})
    for media, definition in body.get('content', {}).items():
        names = body_fields(schema, definition.get('schema', {}))
        parameters = ', '.join(f'<code>{escape(name)}</code>' for name in names)
        fields.append(f'<li>{labels["body"]} · <code>{escape(media)}</code> {parameters}</li>')
    return '<ul>' + ''.join(fields) + '</ul>' if fields else f'<p>{labels["no_inputs"]}</p>'


# The HTTP detail string is returned in Turkish regardless of the guide language.
CLOSED = (403, 'Kayıtlar kapalı.', 'Kayıt durumunu kontrol edin.', 'Check whether registration is open.')
LIMIT = (429, 'Çok fazla deneme. Daha sonra tekrar deneyin.',
         'Retry-After süresini bekleyin.', 'Wait for the interval in Retry-After.')
ERROR_EXAMPLES = {
    'POST /auth/register': (
        CLOSED,
        (409, 'Kayıt ayarları değişti. Sayfayı yenileyin.',
         'Güncel ayarları GET /auth/registration ile alın.', 'Refresh settings with GET /auth/registration.'),
        (422, 'Güvenlik doğrulaması başarısız. Tekrar deneyin.',
         'Kayıt için yeni bir CAPTCHA doğrulaması alın.', 'Complete a fresh CAPTCHA for registration.'),
        LIMIT,
        (503, 'Kayıt e-postası geçici olarak kullanılamıyor.',
         'SMTP ve WIREQUARRY_PUBLIC_URL ayarlarını kontrol edin.', 'Check SMTP and WIREQUARRY_PUBLIC_URL.'),
    ),
    'POST /auth/register/confirm': (
        (400, 'Kayıt bağlantısı geçersiz veya süresi dolmuş.',
         'Kullanılmış veya süresi dolmuş bağlantıyla kayıt tamamlanamaz.',
         'A used or expired link cannot complete registration.'),
        CLOSED,
        (422, 'Parolada en az bir özel karakter olmalı.',
         'GET /auth/password-policy ile geçerli koşulları kontrol edin.',
         'Check the current requirements with GET /auth/password-policy.'),
        LIMIT,
    ),
}


@lru_cache(maxsize=1)
def service_examples():
    return json.loads((DATA / 'api-examples.json').read_text(encoding='utf-8'))


def errors_for(method, path, operation, example):
    if method == 'WS':
        return [(1008, '', 'Oturumu, bağlantı kaynağını ve yakalama erişimini kontrol edin.',
                 'Check the session, origin and capture permissions.')]
    errors = list(ERROR_EXAMPLES.get(f'{method} {path}', ()))
    errors.extend((code, tr, tr, en) for code, tr, en in example.get('errors', []))
    if path in {'/auth/setup', '/auth/login', '/auth/captcha'}:
        errors.append(LIMIT)
    if ('current_password' in example.get('body', {}) or path in {'/auth/password-link', '/auth/security/confirm'}
            or (method == 'PATCH' and path == '/auth/users/{user_id}')):
        errors.append((429, 'Çok fazla giriş denemesi.', *LIMIT[2:]))
    if path not in PUBLIC_PATHS:
        errors.append((401, 'Oturum açmanız gerekiyor.', 'Yeniden oturum açın.', 'Sign in again.'))
    if (path.startswith(('/auth/users', '/libraries/')) or path == '/protocol-rule-presets'
            or (path.startswith('/device-types') and method != 'GET') or path.endswith('/prioritize')
            or (('/alert-rules' in path or '/capture-rules' in path) and not path.endswith('/preview'))):
        errors.append((403, 'Bu işlem için yönetici yetkisi gerekli.', 'Yönetici hesabı gerekir.',
                       'An administrator account is required.'))
    if method in {'POST', 'PUT', 'PATCH', 'DELETE'}:
        errors.append((403, 'Kaynak yerel uygulama ile eşleşmiyor.',
                       'Origin ve X-WireQuarry-Request başlıklarını kontrol edin.',
                       'Check the Origin and X-WireQuarry-Request headers.'))
    if path.startswith(('/sessions/{sid}', '/captures/{sid}')):
        errors.append((404, 'Oturum bulunamadı.', 'Yakalama kimliğini ve erişimi kontrol edin.',
                       'Check the capture ID and access.'))
    if path.startswith('/v1/cases/{cid}'):
        errors.append((404, 'Vaka bulunamadı.', 'Vaka kimliğini ve erişimi kontrol edin.',
                       'Check the case ID and access.'))
    if '422' in operation.get('responses', {}) and not any(e[0] == 422 for e in errors):
        errors.append((422, 'İstek alanları geçersiz.', 'Alanları ve veri türlerini kontrol edin.',
                       'Check field names and value types.'))
    if not errors:
        errors.append((403, 'Vaka erişim anahtarları yalnızca sürümlü API’de geçerlidir.',
                       'Bu istekte vaka anahtarı göndermeyin.', 'Omit the case token for this request.'))
    return sorted(errors, key=lambda item: item[0])


def format_json(value):
    return json.dumps(value, ensure_ascii=False, indent=2)


def request_example(method, path, example):
    params = defaultdict(lambda: 1, user_id=2, right=2, reference='<session_reference>',
                         detection_id='00000000-0000-4000-8000-000000000001', facet='method',
                         rule_key='RECON-001', kind='flow', key='custom-' + '1' * 32)
    params.update(example.get('path', {}))
    target = path.format_map(params)
    if query := example.get('query'):
        target += '?' + urlencode(query)
    verb = 'GET' if method == 'WS' else method
    lines = [f'{verb} {target} HTTP/1.1', 'Host: wirequarry.example.org']
    if path not in PUBLIC_PATHS:
        lines.append('Cookie: __Host-wirequarry_session=<session>')
    if method == 'WS':
        lines.extend(['Origin: https://wirequarry.example.org', 'Connection: Upgrade', 'Upgrade: websocket',
                      'Sec-WebSocket-Version: 13', 'Sec-WebSocket-Key: <nonce>'])
        return '\n'.join(lines)
    if method != 'GET':
        lines.append('X-WireQuarry-Request: 1')
    if path == '/sessions/import':
        lines.extend(['Content-Type: multipart/form-data; boundary=sample', '', '--sample',
                      'Content-Disposition: form-data; name="file"; filename="demo.pcap"',
                      'Content-Type: application/vnd.tcpdump.pcap', '', '<pcap_bytes>', '--sample--'])
    elif 'body' in example:
        lines.extend(['Content-Type: application/json', '', format_json(example['body'])])
    return '\n'.join(lines)


def response_example(method, path, status, example):
    lines = [f'HTTP/1.1 {status} {HTTPStatus(int(status)).phrase}']
    if status == '204':
        return lines[0]
    if method == 'WS':
        lines.extend(['Connection: Upgrade', 'Upgrade: websocket', 'Sec-WebSocket-Accept: <accept>', '',
                      format_json(example['response'])])
    elif path.endswith('/progress'):
        lines.extend(['Content-Type: text/event-stream', '', 'data: ' + json.dumps(example['response']), '', ''])
    elif 'media' in example:
        lines.extend(['Content-Type: ' + example['media'], '', '<binary>'])
    else:
        if path in ('/auth/setup', '/auth/login', '/auth/password'):
            lines.append('Set-Cookie: __Host-wirequarry_session=<session>; Path=/; Secure; HttpOnly; SameSite=Strict')
        lines.extend(['Content-Type: application/json', '', format_json(example['response'])])
    return '\n'.join(lines)


def render_exchange(method, path, operation, example, lang, expanded, errors):
    tr = lang == 'tr'
    status = next(code for code in operation['responses'] if code.startswith('2') or code == '101')
    request = request_example(method, path, example)
    response = response_example(method, path, status, example)
    title = 'Örnek istek, yanıt ve hata kodları' if tr else 'Example request, response and error codes'
    codes = ' · '.join(str(c) for c in sorted({row[0] for row in errors}))
    request_title = 'İstek' if tr else 'Request'
    response_title = 'Yanıt' if tr else 'Response'
    extra = ''
    if path == '/auth/register':
        extra = ('Bu örnekte doğrulama açık. Kapalıysa gövdeye password ekleyin. Başarı yanıtı 201 Created ve JSON null olur.'
                 if tr else 'Verification is on in this example. If off, add password to the body. Success returns 201 Created with JSON null.')
    elif method == 'WS':
        extra = ('101 sonrasındaki JSON bir WebSocket iletisidir. 1008 bağlantı kapatma kodudur.'
                 if tr else 'The JSON after 101 is a WebSocket message. 1008 is a close code.')
    elif path.endswith('/export'):
        extra = ('preview=true dosya yerine aktarım önizlemesini döndürür.'
                 if tr else 'With preview=true the response contains export estimates.')
    note = f'<p>{escape(extra)}</p>' if extra else ''
    return (f'<details class="exchange"{" open" if expanded else ""}><summary>{title} <small>{codes}</small></summary>'
            f'<div class="contract"><section><strong>{request_title}</strong><pre>{escape(request)}</pre></section>'
            f'<section><strong>{response_title}</strong><pre>{escape(response)}</pre></section></div>'
            f'{note}{render_examples(errors, lang)}</details>')


def render_examples(examples, lang):
    if not examples:
        return ''
    heading = 'Örnek hata yanıtları' if lang == 'tr' else 'Example errors (original API messages)'
    rows = []
    for status, detail, tr, en in examples:
        body = json.dumps({'detail': detail}, ensure_ascii=False) if detail else 'Close 1008'
        rows.append(f'<li><strong>{status}</strong> {escape(tr if lang == "tr" else en)}'
                    f'<code>{escape(body, quote=False)}</code></li>')
    return f'<section class="examples"><strong>{heading}</strong><ul>{"".join(rows)}</ul></section>'


def render_reference(schema, lang, search):
    catalogue, template = reference_sources()
    labels = LABELS[lang]
    blocks = {group: [] for group in GROUPS}
    terms = fold(search).split()
    items = list(operations(schema))
    items.append(('WS', '/sessions/{sid}/progress/ws', {'summary': 'Import progress WebSocket', 'responses': {'101': {}}}))
    for method, path, operation in items:
        service = f'{method} {path}'
        if method == 'WS':
            group, purpose, response = 'capture', labels['protocol'], 'JSON · progress events'
        else:
            group, tr, en, response = catalogue.get(service, (
                'other', operation.get('summary', service), operation.get('summary', service), 'JSON',
            ))
            purpose = tr if lang == 'tr' else en
        example = service_examples().get(service)
        examples = errors_for(method, path, operation, example or {})
        example_text = ' '.join(f'{code} {detail} {tr if lang == "tr" else en}' for code, detail, tr, en in examples)
        searchable = fold(f'{service} {purpose} {response} {example_text} {operation.get("summary", "")}')
        if not all(term in searchable for term in terms):
            continue
        codes = ' / '.join(code for code in operation.get('responses', {}) if code.startswith('2') or code == '101')
        result = labels['no_body'] if codes == '204' else response
        inputs = render_inputs(schema, operation, labels)
        exchange = render_exchange(method, path, operation, example, lang, bool(terms), examples) if example is not None else ''
        blocks.setdefault(group, []).append(
            f'<details open><summary><b class="method {method.lower()}">{method}</b><code>{escape(path)}</code></summary>'
            f'<p>{escape(purpose)}</p><div class="contract">'
            f'<section><strong>{labels["inputs"]}</strong>{inputs}</section>'
            f'<section><strong>{labels["response"]} <span class="status">{escape(codes)}</span></strong>'
            f'<p>{escape(result)}</p></section></div>{exchange}</details>'
        )
    categories = {**GROUPS, 'other': ('Diğer servisler', 'Other services')}
    navigation, sections = [], []
    for group, cards in blocks.items():
        if cards:
            heading = categories[group][lang == 'en']
            navigation.append(f'<a href="#{group}">{heading} <small>{len(cards)}</small></a>')
            sections.append(f'<section id="{group}"><h2>{heading}</h2>{"".join(cards)}</section>')
    total = sum(map(len, blocks.values()))
    return template.substitute(
        **labels, lang=lang, alternative='tr' if lang == 'en' else 'en', query=escape(search, quote=True),
        total=total, navigation=''.join(navigation), sections=''.join(sections) or f'<p>{labels["empty"]}</p>',
    )
