from html import escape
from io import BytesIO
from urllib.parse import urlencode

from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

LABELS = {
    'protocols': ('Protokoller', 'Protocols'), 'devices': ('Cihazlar', 'Devices'), 'domains': ('Alan adları', 'Domains'),
    'services': ('Servisler', 'Services'), 'alerts': ('Alarmlar', 'Alerts'), 'dns': ('DNS gözlemleri', 'DNS observations'),
    'tls': ('TLS gözlemleri', 'TLS observations'),
}


def summary(result):
    return [dict(section=key, **line) for key, section in result['sections'].items() for line in section['rows']
            if line['delta'] or line['latency_delta']]


def evidence_link(row, origin, case_id, include_hidden):
    if not row or not row.get('evidence'):
        return '—'
    item = row['evidence']
    params = {'include_hidden': 'true'} if include_hidden else {}
    if case_id is not None:
        params['case_id'] = case_id
    scope = '?' + escape(urlencode(params)) if params else ''
    base = f'{escape(origin)}/v1/evidence/{item["capture_id"]}/{item["kind"]}/{item["id"]}'
    link = f'<a href="{base}{scope}">#{item["id"]}</a>'
    if item['kind'] == 'packet':
        link += f' · <a href="{base}/pcapng{scope}">PCAPNG</a> · frame.number == 1'
    return link


def report(result, language, kind, origin, case_id=None):
    en = language == 'en'
    title = 'WireQuarry Capture Comparison' if en else 'WireQuarry Yakalama Karşılaştırması'
    left, right = result['left'], result['right']
    note = 'DNS/TLS observations may be sampled. Evidence links require the local workspace.' if en else \
           'DNS/TLS gözlemleri örneklemle sınırlı olabilir. Kanıt bağlantıları yerel çalışma alanını açar.'
    intro = f'{escape(left["filename"])} ({left["packets"]}) → {escape(right["filename"])} ({right["packets"]})'
    scope = result['scope']
    end = scope['end'] if scope['end'] is not None else '—'
    interval = f'{"Relative time window" if en else "Göreli zaman aralığı"} · {scope["start"]}–{end} s'
    lines = summary(result)
    rows = []
    for line in lines[:500]:
        latency = f' · {line["latency_delta"]:+.3f} ms' if line['latency_delta'] is not None else ''
        a, b = (evidence_link(line[side], origin, case_id, scope['include_hidden']) for side in ('left', 'right'))
        rows.append(f'{escape(LABELS[line["section"]][en])} · {escape(line["label"])} · {line["delta"]:+d}{latency} · {a} → {b}')
    if len(lines) > len(rows):
        rows.append('Additional results are available in JSON.' if en else 'Diğer sonuçlar JSON çıktısında yer alır.')
    if kind == 'html':
        return (f'<!doctype html><html lang="{language}"><meta charset="utf-8"><title>{title}</title>'
                f'<h1>{title}</h1><p>{intro}</p><p>{interval}</p><p>{note}</p><ul>' + ''.join(f'<li>{row}</li>' for row in rows) + '</ul>')
    buffer = BytesIO()
    style = ParagraphStyle('Report', fontName='PacketSans', fontSize=9, leading=13, splitLongWords=True)
    heading = ParagraphStyle('Title', fontName='PacketSans-Bold', fontSize=16, leading=22)
    contents = [Paragraph(title, heading), Spacer(1, 10), Paragraph(intro, style), Paragraph(interval, style), Paragraph(note, style), Spacer(1, 13)]
    contents.extend(Paragraph(row, style) for row in rows)
    SimpleDocTemplate(buffer, title=title).build(contents)
    return buffer.getvalue()
