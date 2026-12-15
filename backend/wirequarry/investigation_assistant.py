from json import dumps, loads
from os import environ
from typing import Annotated, Literal
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from pydantic import BaseModel, Field

from .investigation_reports import summary


class Pick(BaseModel):
    index: Annotated[int, Field(ge=0, le=29)]
    reason: Literal['volume', 'latency', 'presence']


class Picks(BaseModel):
    picks: Annotated[list[Pick], Field(max_length=5)]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def configured_model():
    name = environ.get('WIREQUARRY_OLLAMA_MODEL', '').strip()
    return name if name and not name.endswith(('-cloud', ':cloud')) else None


def prioritize(result, model):
    rows = summary(result)
    rows.sort(key=lambda row: (-int(bool(row['latency_delta'])), -abs(row['delta']), row['key']))
    rows = rows[:30]
    if not rows:
        return []
    facts = [{key: row[key] for key in ('section', 'delta', 'latency_delta', 'change')} for row in rows]
    request = Request('http://127.0.0.1:11434/api/chat', headers={'Content-Type': 'application/json'}, data=dumps({
        'model': model, 'stream': False, 'format': Picks.model_json_schema(), 'options': {'temperature': 0, 'num_predict': 300},
        'messages': [{'role': 'system', 'content': 'Rank up to five evidence rows by investigation value. Return only indexes and reasons. '
            'Use volume for count changes, latency for a measured latency change, presence for a one-sided observation.'},
                     {'role': 'user', 'content': dumps(facts)}],
    }).encode())
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=50) as response:
        raw = response.read(262145)
    if len(raw) > 262144:
        raise ValueError('Response too large')
    picks = Picks.model_validate_json(loads(raw)['message']['content']).picks
    used, output = set(), []
    for pick in picks:
        if pick.index in used or pick.index >= len(rows):
            continue
        row = rows[pick.index]
        valid = {'volume': bool(row['delta']), 'latency': bool(row['latency_delta']), 'presence': row['change'] != 'both'}
        if valid[pick.reason]:
            used.add(pick.index)
            output.append(dict(row, reason=pick.reason))
    return output
