"""AI and threat-intel clients checked against the vendors' API documentation (simulated replies)."""
from __future__ import annotations

import json

import httpx
import pytest
import respx

from app.connectors import CrowdStrikeNGSIEMConnector
from app.providers import LLMProvider, ProviderError
from app.ti import normalize_vt

ANT = "https://api.anthropic.test/v1/messages"
OAI = "https://llm.test/v1/chat/completions"
OLL = "http://ollama.test/api/chat"


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr("app.providers.time.sleep", lambda s: None)


def claude(**config):
    return LLMProvider({"kind": "anthropic", "base_url": "https://api.anthropic.test", "api_key": "k", "model": "claude-sonnet-5-6", "config": config})


def openai(**config):
    return LLMProvider({"kind": "openai", "base_url": "https://llm.test/v1", "api_key": "k", "model": "m", "config": config})


def ollama(**config):
    return LLMProvider({"kind": "ollama", "base_url": "http://ollama.test", "model": "qwen3:8b", "config": config})


def claude_reply(stop="end_turn", text='{"a": 1}', **extra):
    return httpx.Response(200, json={"model": "claude-sonnet-5-6", "stop_reason": stop, "usage": {"input_tokens": 5, "output_tokens": 6},
                                     "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": text}], **extra})


def openai_reply(finish="stop", content='{"a": 1}', **msg):
    return httpx.Response(200, json={"model": "m", "usage": {}, "choices": [{"finish_reason": finish, "message": {"content": content, **msg}}]})


# --------------------------------------------------------------------- Claude
@respx.mock
def test_claude_request_has_no_sampling_parameters_and_room_for_thinking():
    """Current models answer 400 to temperature, and thinking counts towards max_tokens."""
    route = respx.post(ANT).mock(return_value=claude_reply())
    assert claude(temperature=0.1).complete("s", "u", max_tokens=1200).text == '{"a": 1}'
    body = json.loads(route.calls[0].request.content)
    assert not {"temperature", "top_p", "top_k"} & set(body) and body["max_tokens"] >= 8000


@respx.mock
@pytest.mark.parametrize("stop,word", [("max_tokens", "cut off"), ("refusal", "declined"), ("model_context_window_exceeded", "cut off")])
def test_claude_unfinished_answers_are_errors(stop, word):
    """A cut-off list of findings can still be valid JSON; it must not pass as the full answer."""
    respx.post(ANT).mock(return_value=claude_reply(stop))
    with pytest.raises(ProviderError, match=word):
        claude().complete("s", "u")


@respx.mock
def test_overload_is_retried():
    route = respx.post(ANT).mock(side_effect=[httpx.Response(529, json={}), httpx.Response(429, headers={"retry-after": "1"}, json={}), claude_reply()])
    assert claude().complete("s", "u").text and route.call_count == 3


# --------------------------------------------------------------------- OpenAI
@respx.mock
def test_openai_drops_only_the_parameter_that_was_rejected():
    def reply(request):
        body = json.loads(request.content)
        for name in ("max_tokens", "temperature"):
            if name in body:
                return httpx.Response(400, json={"error": {"param": name, "message": f"Unsupported parameter: '{name}' is not supported with this model."}})
        return openai_reply()
    route = respx.post(OAI).mock(side_effect=reply)
    assert openai().complete("s", "u").text == '{"a": 1}'
    final = json.loads(route.calls[-1].request.content)
    assert final["max_completion_tokens"] >= 8000 and final["response_format"] == {"type": "json_object"}


@respx.mock
@pytest.mark.parametrize("reply,word", [(openai_reply("length"), "cut off"), (openai_reply("content_filter"), "declined"),
                                        (openai_reply("stop", None, refusal="I can't help"), "declined")])
def test_openai_unfinished_answers_are_errors(reply, word):
    respx.post(OAI).mock(return_value=reply)
    with pytest.raises(ProviderError, match=word):
        openai().complete("s", "u")


@respx.mock
def test_openai_real_error_is_not_hidden_by_retries():
    route = respx.post(OAI).mock(return_value=httpx.Response(401, json={"error": {"message": "bad key"}}))
    with pytest.raises(ProviderError, match="401"):
        openai().complete("s", "u")
    assert route.call_count == 1


# --------------------------------------------------------------------- Ollama
def ollama_reply(done="stop", prompt_tokens=100):
    return httpx.Response(200, json={"model": "qwen3:8b", "message": {"content": '{"a": 1}'}, "done_reason": done, "prompt_eval_count": prompt_tokens, "eval_count": 5})


@respx.mock
def test_ollama_context_window_is_large_enough_for_the_prompt():
    """Ollama defaults to 4096 tokens and drops what does not fit without an error."""
    route = respx.post(OLL).mock(return_value=ollama_reply(prompt_tokens=20000))
    ollama().complete("s", "x" * 60000)
    options = json.loads(route.calls[0].request.content)["options"]
    assert options["num_ctx"] >= 60000 // 3 + options["num_predict"]


@respx.mock
def test_ollama_prompt_that_cannot_fit_is_refused_not_cut():
    route = respx.post(OLL).mock(return_value=ollama_reply())
    with pytest.raises(ProviderError, match="does not fit"):
        ollama(context_tokens=8192).complete("s", "x" * 60000)
    assert not route.called


@respx.mock
def test_ollama_cut_off_answer_is_an_error():
    respx.post(OLL).mock(return_value=ollama_reply("length"))
    with pytest.raises(ProviderError, match="cut off"):
        ollama().complete("s", "u")


# ------------------------------------------------------------------ Google TI
@pytest.mark.parametrize("value,verdict", [("VERDICT_MALICIOUS", "malicious"), ("VERDICT_SUSPICIOUS", "suspicious"),
                                           ("VERDICT_BENIGN", "benign"), ("VERDICT_UNDETECTED", "unknown")])
def test_google_ti_verdict_is_read(value, verdict):
    attrs = {"gti_assessment": {"verdict": {"value": value}, "threat_score": {"value": 1}, "severity": {"value": "SEVERITY_LOW"}},
             "last_analysis_stats": {"harmless": 70}}
    out = normalize_vt("GTI", "1.2.3.4", "ip", {"data": {"attributes": attrs}})
    assert out["verdict"] == verdict and out["score"] == 1  # the score runs from 0 to 100


# ---------------------------------------------------------------- CrowdStrike
@respx.mock
@pytest.mark.parametrize("query,rows,matched,truncated", [
    ("#event_simpleName=ProcessRollup2 | table([ComputerName])", 200, 5000, True),   # table() stops at 200 rows
    ("x | tail(50)", 50, 5000, True),
    ("x | table([a], limit=1000)", 30, 30, False),
    ("x | groupBy([ComputerName], function=count())", 12, 5000, False),
    ("x | groupBy([ComputerName]) | sort(_count, limit=100)", 100, 5000, True),
    ("x | count()", 1, 5000, False),
])
def test_crowdstrike_row_limits_of_list_functions_are_seen(query, rows, matched, truncated):
    base = "https://api.crowdstrike.test"
    respx.post(f"{base}/oauth2/token").mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    respx.post(url__regex=r".*/queryjobs$").mock(return_value=httpx.Response(200, json={"id": "j"}))
    respx.get(url__regex=r".*/queryjobs/j.*").mock(return_value=httpx.Response(200, json={
        "done": True, "events": [{"n": i} for i in range(rows)], "metaData": {"isAggregate": True, "eventCount": matched, "processedEvents": 9}}))
    conn = CrowdStrikeNGSIEMConnector({"kind": "crowdstrike_ngsiem", "read_only": True, "config": {"base_url": base}, "secret": {"client_id": "c", "client_secret": "s"}})
    res = conn.run_query(query, limit=500)
    assert res.truncated is truncated and (res.row_count > rows) is truncated
