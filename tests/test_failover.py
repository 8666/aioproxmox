"""Tests for moving to another node of the cluster when the configured host is gone."""

import asyncio
import ssl
import time
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import aiohttp
from aiohttp.client_reqrep import ConnectionKey
import pytest

from aioproxmox import ProxmoxHTTPAuth, ProxmoxVE
from aioproxmox.const import PROBE_TIMEOUT
from aioproxmox.endpoints import ClusterEndpoint
from aioproxmox.exceptions import (
    ProxmoxAPIError,
    ProxmoxAuthError,
    ProxmoxConnectionError,
    ProxmoxSSLError,
)


def _client_with_session() -> tuple[ProxmoxVE, AsyncMock]:
    session = AsyncMock(spec=aiohttp.ClientSession)
    login = AsyncMock()
    login.status = 200
    login.json.return_value = {"data": {"ticket": "t2", "CSRFPreventionToken": "c2"}}
    session.post.return_value.__aenter__.return_value = login
    pve = ProxmoxVE(
        session=session, host="192.0.2.1", user="root@pam", password="secret"
    )
    assert isinstance(pve.auth, ProxmoxHTTPAuth)
    pve.auth.birth_time = time.monotonic()
    pve.auth.pve_auth_ticket = "t1"
    return pve, session


def _response(status: int, payload: object = None, text: str = "") -> AsyncMock:
    response = AsyncMock()
    response.status = status
    response.json.return_value = {"data": payload}
    response.text.return_value = text
    return response


def _connection_key() -> ConnectionKey:
    return ConnectionKey._make(
        {"host": "192.0.2.1", "port": 8006}.get(field)
        for field in ConnectionKey._fields
    )


def _never_connected() -> aiohttp.ClientConnectorError:
    """What aiohttp raises where no connection was made, so nothing was sent."""
    return aiohttp.ClientConnectorError(
        _connection_key(), OSError(111, "Connection refused")
    )


def _answering(pve: ProxmoxVE, session: AsyncMock, answers: list[object]) -> list[str]:
    """Hand out `answers` in order, noting the host the client is on for each."""
    in_use: list[str] = []
    pending = iter(answers)

    def answer() -> object:
        in_use.append(pve.host)
        result = next(pending)
        if isinstance(result, Exception):
            raise result
        return result

    session.request.return_value.__aenter__.side_effect = answer
    return in_use


@pytest.mark.asyncio
async def test_failover_moves_to_the_next_host_that_answers():
    """The configured host is gone; the second candidate answers `version`."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request on host 1
        aiohttp.ClientConnectionError("refused"),  # host 1, asked whether it is there
        aiohttp.ClientConnectionError("refused"),  # version probe on host 2
        _response(200, {"version": "9.2"}),  # version probe on host 3
        _response(200, {"ok": 1}),  # the request, repeated on host 3
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert pve.host == "192.0.2.3"
    assert pve.base_url == "https://192.0.2.3:8006/api2/json"
    assert pve.auth.base_url == pve.base_url
    urls = [call.kwargs["url"] for call in session.request.call_args_list]
    assert urls[-1] == "https://192.0.2.3:8006/api2/json/nodes"


@pytest.mark.asyncio
async def test_a_renewal_meeting_a_dead_host_fails_over_too():
    """The hourly ticket renewal is the first thing to hit a host that went away.

    A password client renews its ticket before a request once the ticket is an
    hour old. That renewal used to run outside the failover, so a dead host was
    reported instead of left for another node - for every request from then on.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    pve.auth.birth_time = time.monotonic() - 2 * pve.auth.renew_age
    login = AsyncMock()
    login.status = 200
    login.json.return_value = {"data": {"ticket": "t2", "CSRFPreventionToken": "c2"}}
    session.post.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # renewal on host 1
        login,  # renewal on host 2
    ]
    session.request.return_value.__aenter__.side_effect = [
        _response(200, {"version": "9.2"}),  # version probe on host 2
        _response(200, {"ok": 1}),  # the request on host 2
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert pve.host == "192.0.2.2"
    assert pve.auth.pve_auth_ticket == "t2"
    renewals = [call.args[0] for call in session.post.call_args_list]
    assert renewals == [
        "https://192.0.2.1:8006/api2/json/access/ticket",
        "https://192.0.2.2:8006/api2/json/access/ticket",
    ]


@pytest.mark.asyncio
async def test_a_burst_of_renewals_moves_once():
    """Every request of a burst renews the old ticket, and every renewal fails.

    The renewal has its proof and does not ask the host again - so without
    saying which host it failed on, each one took another step around the
    cluster, a dead host's probe included, one after the other.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    pve.auth.birth_time = time.monotonic() - 2 * pve.auth.renew_age
    login = _response(200, {"ticket": "t2", "CSRFPreventionToken": "c2"})

    async def renewal() -> AsyncMock:
        attempt = session.post.call_count
        await asyncio.sleep(0)  # the other request gets as far as this one
        if attempt <= 2:
            raise aiohttp.ClientConnectionError("refused")  # both, on host 1
        return login

    session.post.return_value.__aenter__.side_effect = renewal
    session.request.return_value.__aenter__.side_effect = [
        _response(200, {"version": "9.2"}),  # host 2 answers, asked once
        _response(200, {"ok": 1}),  # one request there
        _response(200, {"ok": 1}),  # and the other
    ]

    answers = await asyncio.gather(
        pve.request("GET", "nodes"), pve.request("GET", "nodes")
    )

    assert answers == [{"ok": 1}, {"ok": 1}]
    assert pve.host == "192.0.2.2"
    urls = [call.kwargs["url"] for call in session.request.call_args_list]
    assert urls == [
        "https://192.0.2.2:8006/api2/json/access/ticket",
        "https://192.0.2.2:8006/api2/json/nodes",
        "https://192.0.2.2:8006/api2/json/nodes",
    ]


@pytest.mark.asyncio
async def test_without_another_host_the_failure_is_reported():
    """A single host has nowhere to go; the connection error reaches the caller."""
    pve, session = _client_with_session()
    session.request.return_value.__aenter__.side_effect = aiohttp.ClientConnectionError(
        "refused"
    )

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes")
    assert pve.hosts == ("192.0.2.1",)


@pytest.mark.asyncio
async def test_learn_hosts_from_cluster_status():
    """Every node's corosync address except the local one is remembered, once."""
    pve, session = _client_with_session()
    session.request.return_value.__aenter__.return_value = _response(
        200,
        [
            {"type": "cluster", "name": "lab", "nodes": 3},
            {"type": "node", "name": "pve1", "ip": "192.0.2.1", "local": 1},
            {"type": "node", "name": "pve2", "ip": "192.0.2.2", "local": 0},
            {"type": "node", "name": "pve3", "ip": "192.0.2.3"},
        ],
    )

    await pve.learn_hosts_from_cluster()
    await pve.learn_hosts_from_cluster()

    assert pve.hosts == ("192.0.2.1", "192.0.2.2", "192.0.2.3")


@pytest.mark.asyncio
async def test_learning_hosts_survives_a_refused_status_read():
    """cluster/status needs no privilege, but a 403 still must not break setup."""
    pve, session = _client_with_session()
    session.request.return_value.__aenter__.return_value = _response(403, text="denied")

    await pve.learn_hosts_from_cluster()

    assert pve.hosts == ("192.0.2.1",)


@pytest.mark.asyncio
async def test_cluster_status_lists_the_nodes():
    """cluster/status: the cluster entry and one entry per node, dicts only."""
    mock_client = MagicMock()
    mock_client.request = AsyncMock(
        return_value=[
            {"type": "cluster", "name": "lab"},
            {"type": "node", "name": "pve1", "ip": "192.0.2.1", "local": 1},
            "nonsense",
        ]
    )
    entries = await ClusterEndpoint(mock_client).status()
    assert [entry["type"] for entry in entries] == ["cluster", "node"]
    mock_client.request.assert_called_with("GET", "cluster/status")


@pytest.mark.asyncio
async def test_a_request_for_a_node_that_is_down_keeps_the_host():
    """A host that answers is kept, whatever the request ran into.

    A path names a node, and the host forwards what is not its own. With
    that node down, pveproxy fails the connection - which used to read as
    "this host stopped answering", so the client walked the cluster,
    repeating the same doomed request on every node. On a cluster of two
    the walk lands on the node that is down.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("no route to host"),  # the request
        _response(200, {"version": "9.2"}),  # the host itself is fine
    ]

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes/pve-04/lxc/505/status/current")

    assert pve.host == "192.0.2.1"
    assert pve.base_url == "https://192.0.2.1:8006/api2/json"


@pytest.mark.asyncio
async def test_the_second_request_to_meet_a_dead_host_does_not_switch_again():
    """Once one request has moved the client, the next one stays put.

    Every consumer polls on its own, so several requests hit the dead host
    at once. The first moves; the rest find a host that answers and leave
    it alone instead of each taking another step around the cluster.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # first request
        aiohttp.ClientConnectionError("refused"),  # host 1, asked and silent
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, {"ok": 1}),  # first request, repeated
        aiohttp.ClientConnectionError("refused"),  # second request
        _response(200, {"version": "9.2"}),  # host 2 still answers
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert pve.host == "192.0.2.2"

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes/pve-04/status/current")

    assert pve.host == "192.0.2.2"


@pytest.mark.asyncio
async def test_a_probe_does_not_wait_out_the_whole_timeout():
    """The probe is given its own, shorter timeout.

    It runs after a request has already waited out `timeout`, and a cluster
    of four would otherwise spend a minute of probes before giving up.
    """
    pve, session = _client_with_session()
    pve.timeout = 30.0
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request
        aiohttp.ClientConnectionError("refused"),  # host 1 is really gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, {"ok": 1}),  # the request, repeated
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}

    timeouts = [call.kwargs["timeout"].total for call in session.request.call_args_list]
    assert timeouts == [30.0, PROBE_TIMEOUT, PROBE_TIMEOUT, 30.0]


@pytest.mark.asyncio
async def test_the_second_request_repeats_where_the_first_moved_to():
    """A request that failed on the host another one has already left.

    Every consumer polls on its own, so a dead host is met by several
    requests at once. The first moves the client; the rest failed on a
    host that is no longer the one in use, and are simply repeated on the
    new one - instead of each taking another step around the cluster, or
    failing for a cycle because the new host answers the probe.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the first request
        aiohttp.ClientConnectionError("refused"),  # host 1 is really gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, {"first": 1}),  # the first request, repeated
    ]

    assert await pve.request("GET", "nodes") == {"first": 1}
    assert pve.host == "192.0.2.2"
    asked = session.request.call_count

    assert await pve.failover(from_host="192.0.2.1") is True

    assert pve.host == "192.0.2.2"
    # Nothing was asked of anyone: the switch had already happened.
    assert session.request.call_count == asked


@pytest.mark.asyncio
async def test_a_candidate_is_asked_without_credentials():
    """The probe carries neither the ticket nor a token.

    It asked `version` with the client's credentials, so with `verify_ssl`
    off whatever sat on a reused or stale address received them before the
    client had decided anything. `access/ticket` answers anyone, at once.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.post.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the login on host 1
        _response(200, {"ticket": "t2", "CSRFPreventionToken": "c2"}),  # on host 2
    ]
    session.request.return_value.__aenter__.side_effect = [
        _response(200, None),  # host 2, access/ticket asked without credentials
        _response(200, {"ok": 1}),  # the request there
    ]
    pve.auth.birth_time = time.monotonic() - 2 * pve.auth.renew_age

    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert pve.host == "192.0.2.2"
    probe = session.request.call_args_list[0].kwargs
    assert probe["url"] == "https://192.0.2.2:8006/api2/json/access/ticket"
    assert "Cookie" not in probe["headers"]
    assert "Authorization" not in probe["headers"]
    assert "CSRFPreventionToken" not in probe["headers"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        _response(500, text="internal error"),
        _response(401, text="no ticket"),
    ],
    ids=["an error", "a refusal"],
)
async def test_only_a_proxmox_answer_makes_a_host(answer: AsyncMock):
    """A candidate that does not answer as Proxmox does is passed over.

    Any status used to count as "the host is there" - a reused address
    on port 8006, a web server's error page included, could become the
    new host. `access/ticket` answers a healthy Proxmox with 200 and
    `{"data": null}`; another status or a body that is not JSON is not taken.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    in_use = _answering(
        pve,
        session,
        [
            aiohttp.ClientConnectionError("refused"),  # the request on host 1
            aiohttp.ClientConnectionError("refused"),  # host 1, asked again
            answer,  # host 2, asked
            _response(200, None),  # host 3, asked
            _response(200, {"ok": 1}),  # the request there
        ],
    )

    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert pve.host == "192.0.2.3"
    assert in_use == ["192.0.2.1", "192.0.2.1", "192.0.2.1", "192.0.2.1", "192.0.2.3"]


@pytest.mark.asyncio
async def test_a_web_page_is_not_a_proxmox_answer():
    """A 200 that is not JSON - another server's page - is not taken either."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    page = _response(200)
    page.json.side_effect = ValueError("Expecting value")
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request on host 1
        aiohttp.ClientConnectionError("refused"),  # host 1, asked again
        page,  # host 2 answers with a page
    ]

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes")

    assert pve.host == "192.0.2.1"


@pytest.mark.asyncio
async def test_a_fresh_membership_list_replaces_the_peers():
    """A cluster that lost a node does not keep it as a fallback for good.

    Suggested for the Home Assistant integration by Nick Triantos: after a
    cluster is reduced, or split into standalone servers, an address that
    once belonged to a peer can by then answer for a machine of its own.
    """
    pve, _session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])

    pve.learn_hosts(["192.0.2.3"], replace=True)

    assert pve.hosts == ("192.0.2.1", "192.0.2.3")
    assert pve.host == "192.0.2.1"


@pytest.mark.asyncio
async def test_replacing_keeps_known_hosts_in_their_place():
    """The cluster names its nodes in a different order every time it is asked.

    The order here is the order the hosts are tried in, and what a caller
    stores. Neither should be reshuffled by the same nodes coming back in
    another order.
    """
    pve, _session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3", "192.0.2.4"], replace=True)

    pve.learn_hosts(["192.0.2.4", "192.0.2.2", "192.0.2.3"], replace=True)

    assert pve.hosts == ("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")

    # One node gone and one new: the others stay where they were.
    pve.learn_hosts(["192.0.2.5", "192.0.2.4", "192.0.2.2"], replace=True)

    assert pve.hosts == ("192.0.2.1", "192.0.2.2", "192.0.2.4", "192.0.2.5")
    assert pve.host == "192.0.2.1"


@pytest.mark.asyncio
async def test_replacing_keeps_the_host_in_use():
    """The address being talked to stays, named by the cluster or not.

    Dropping it would leave the client pointing at a host it no longer
    admits to knowing, and the index would move under the request in
    flight.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, {"ok": 1}),  # the request, repeated
    ]
    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert pve.host == "192.0.2.2"

    # A membership list that knows neither the configured host's peer nor
    # the host in use.
    pve.learn_hosts(["192.0.2.9"], replace=True)

    assert pve.host == "192.0.2.2"
    assert pve.hosts == ("192.0.2.1", "192.0.2.9", "192.0.2.2")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "broke",
    [aiohttp.ServerDisconnectedError(), TimeoutError()],
    ids=["disconnected", "timed out"],
)
async def test_a_command_that_may_have_arrived_is_not_sent_again(broke: Exception):
    """A connection that broke after it was made may have delivered the command.

    Proxmox can hold the `shutdown` already when its answer is lost. With
    the host silent afterwards the client moves - but sending the command
    again on the next node would run it twice, so the error is raised and
    the caller decides.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        broke,  # the command: sent, and then nothing
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, "UPID:pve2:shutdown"),  # the command a second time, if sent
    ]

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("POST", "nodes/pve/qemu/100/status/shutdown")

    assert pve.host == "192.0.2.2"
    methods = [call.kwargs["method"] for call in session.request.call_args_list]
    assert methods == ["POST", "GET", "GET"]


@pytest.mark.asyncio
async def test_a_read_is_repeated_whatever_broke():
    """A read changes nothing, so it is repeated on the new host every time."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ServerDisconnectedError(),  # the read, cut off
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, {"ok": 1}),  # the read, repeated
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert pve.host == "192.0.2.2"


@pytest.mark.asyncio
async def test_a_command_that_never_left_is_sent_on_the_next_host():
    """Where no connection was made nothing was sent, and repeating is safe."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        _never_connected(),  # the command, to a host that is not there
        _never_connected(),  # host 1, asked and silent
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, "UPID:pve2:shutdown"),  # the command, on host 2
    ]

    task = await pve.request("POST", "nodes/pve/qemu/100/status/shutdown")

    assert task == "UPID:pve2:shutdown"
    urls = [call.kwargs["url"] for call in session.request.call_args_list]
    assert urls[-1] == (
        "https://192.0.2.2:8006/api2/json/nodes/pve/qemu/100/status/shutdown"
    )


@pytest.mark.asyncio
async def test_a_candidate_is_asked_without_moving_the_client():
    """Until a candidate has answered, the client stays where it is.

    Other requests do not wait for the lock. Pointing the whole client at
    each candidate in turn sent them to a host nobody had heard from yet -
    a dead one, for as long as its probe took.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    in_use = _answering(
        pve,
        session,
        [
            aiohttp.ClientConnectionError("refused"),  # the request on host 1
            aiohttp.ClientConnectionError("refused"),  # host 1, asked and silent
            aiohttp.ClientConnectionError("refused"),  # host 2, silent too
            _response(200, {"version": "9.2"}),  # host 3 answers
            _response(200, {"ok": 1}),  # the request, repeated on host 3
        ],
    )

    assert await pve.request("GET", "nodes") == {"ok": 1}

    urls = [call.kwargs["url"] for call in session.request.call_args_list]
    assert urls == [
        "https://192.0.2.1:8006/api2/json/nodes",
        "https://192.0.2.1:8006/api2/json/access/ticket",
        "https://192.0.2.2:8006/api2/json/access/ticket",
        "https://192.0.2.3:8006/api2/json/access/ticket",
        "https://192.0.2.3:8006/api2/json/nodes",
    ]
    assert in_use == ["192.0.2.1"] * 4 + ["192.0.2.3"]
    assert pve.auth.base_url == "https://192.0.2.3:8006/api2/json"


@pytest.mark.asyncio
async def test_with_nobody_answering_the_client_never_left():
    """A round that finds no one leaves the client on the host it was on."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    in_use = _answering(pve, session, [aiohttp.ClientConnectionError("refused")] * 4)

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes")

    assert in_use == ["192.0.2.1"] * 4
    assert pve.base_url == "https://192.0.2.1:8006/api2/json"


@pytest.mark.asyncio
async def test_a_host_dropped_while_it_was_asked_is_not_moved_to():
    """The list may be replaced under a round of probes; the round follows it."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    answers = iter(
        [
            aiohttp.ClientConnectionError("refused"),  # the request on host 1
            aiohttp.ClientConnectionError("refused"),  # host 1, asked and silent
            _response(200, {"version": "9.2"}),  # host 2 answers, but too late
            _response(200, {"version": "9.2"}),  # host 3 answers
            _response(200, {"ok": 1}),  # the request, repeated on host 3
        ]
    )

    def answer() -> object:
        if session.request.call_count == 3:
            # While host 2 is asked, the cluster stops naming it.
            pve.learn_hosts(["192.0.2.3"], replace=True)
        result = next(answers)
        if isinstance(result, Exception):
            raise result
        return result

    session.request.return_value.__aenter__.side_effect = answer

    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert pve.hosts == ("192.0.2.1", "192.0.2.3")
    assert pve.host == "192.0.2.3"


@pytest.mark.asyncio
async def test_a_probe_never_waits_longer_than_a_request():
    """A client whose own timeout is the shorter one uses that for the probe.

    The default is: 5 s against the probe's 10. A probe that outlasts the
    request it follows is not the short question it was meant to be.
    """
    pve, session = _client_with_session()
    assert pve.timeout < PROBE_TIMEOUT
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request
        aiohttp.ClientConnectionError("refused"),  # host 1 is really gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, {"ok": 1}),  # the request, repeated
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}

    timeouts = [call.kwargs["timeout"].total for call in session.request.call_args_list]
    assert timeouts == [pve.timeout] * 4


@pytest.mark.asyncio
async def test_the_first_login_leaves_a_host_that_is_not_there():
    """`connect()` with peers kept from an earlier session, the configured host off.

    The login is not a `request()`, so it used to raise with a list of
    working nodes at hand.
    """
    session = AsyncMock(spec=aiohttp.ClientSession)
    pve = ProxmoxVE(
        session=session, host="192.0.2.1", user="root@pam", password="secret"
    )
    pve.learn_hosts(["192.0.2.2"])
    session.post.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the login on host 1
        _response(200, {"ticket": "t1", "CSRFPreventionToken": "c1"}),  # on host 2
    ]
    session.request.return_value.__aenter__.side_effect = [
        _response(200, None),  # host 2, access/ticket asked without credentials
        _response(200, []),  # cluster/resources there
    ]

    await pve.connect()

    assert pve.host == "192.0.2.2"
    logins = [call.args[0] for call in session.post.call_args_list]
    assert logins == [
        "https://192.0.2.1:8006/api2/json/access/ticket",
        "https://192.0.2.2:8006/api2/json/access/ticket",
    ]


@pytest.mark.asyncio
async def test_the_first_login_with_nowhere_to_go_reports_the_failure():
    """Without a list, `connect()` raises what the login raised."""
    session = AsyncMock(spec=aiohttp.ClientSession)
    pve = ProxmoxVE(
        session=session, host="192.0.2.1", user="root@pam", password="secret"
    )
    session.post.return_value.__aenter__.side_effect = aiohttp.ClientConnectionError(
        "refused"
    )

    with pytest.raises(ProxmoxConnectionError):
        await pve.connect()

    session.request.assert_not_called()


@pytest.mark.asyncio
async def test_a_learned_host_is_kept_once_however_it_is_spelled():
    """Hosts are compared the way the configured one is stored."""
    pve, _session = _client_with_session()

    pve.learn_hosts(["192.0.2.1:8006", "192.0.2.2:8006", "192.0.2.2"])

    assert pve.hosts == ("192.0.2.1", "192.0.2.2")


@pytest.mark.asyncio
async def test_what_is_not_an_address_is_not_learned():
    """An entry of `cluster/status` need not carry an address at all."""
    pve, _session = _client_with_session()
    named: list[Any] = ["192.0.2.2", "", None, 7]

    pve.learn_hosts(named)

    assert pve.hosts == ("192.0.2.1", "192.0.2.2")


@pytest.mark.asyncio
async def test_a_bare_ipv6_address_is_its_bracketed_self():
    """`cluster/status` gives an IPv6 address bare; the client keeps it bracketed."""
    session = AsyncMock(spec=aiohttp.ClientSession)
    pve = ProxmoxVE(
        session=session, host="2001:db8::1", user="root@pam", password="secret"
    )

    pve.learn_hosts(["2001:db8::1", "2001:db8::2"])
    pve.learn_hosts(["2001:db8::2", "[2001:db8::2]"], replace=True)

    assert pve.hosts == ("[2001:db8::1]", "[2001:db8::2]")


@pytest.mark.asyncio
async def test_a_certificate_that_does_not_verify_is_reported_not_left():
    """A broken certificate is not a host that is gone.

    The host is there and says who it is; that the client does not believe
    it is for the user to hear about, and the node next to it is no answer.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectorCertificateError(
            _connection_key(), ssl.SSLCertVerificationError("self-signed certificate")
        ),
        _response(200, {"version": "9.2"}),  # host 2, if it were asked
        _response(200, {"ok": 1}),  # the request there, if it were sent
    ]

    with pytest.raises(ProxmoxSSLError):
        await pve.request("GET", "nodes")

    assert pve.host == "192.0.2.1"
    assert session.request.call_count == 1


@pytest.mark.asyncio
async def test_a_candidate_whose_certificate_does_not_verify_is_passed_over():
    """With verification on, a fallback has to present a certificate that holds."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request on host 1
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        aiohttp.ClientConnectorCertificateError(
            _connection_key(), ssl.SSLCertVerificationError("hostname mismatch")
        ),  # host 2 answers as somebody else
        _response(200, {"version": "9.2"}),  # host 3 answers
        _response(200, {"ok": 1}),  # the request, repeated on host 3
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert pve.host == "192.0.2.3"


@pytest.mark.asyncio
async def test_a_dead_ticket_met_on_the_next_host_is_replaced_there():
    """The host is gone and the ticket died as well: both are answered, in turn.

    A client that slept through the ticket's two hours wakes up to a 401,
    and where the configured host is off by then, that 401 comes from the
    node the client has just moved to. The password is still here.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(401, text="ticket expired"),  # the request there, old ticket
        _response(200, {"ok": 1}),  # and again, with the new one
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}

    assert pve.host == "192.0.2.2"
    assert pve.auth.pve_auth_ticket == "t2"
    logins = [call.args[0] for call in session.post.call_args_list]
    assert logins == ["https://192.0.2.2:8006/api2/json/access/ticket"]


@pytest.mark.asyncio
async def test_a_password_refused_on_the_next_host_is_final():
    """The login on the new host is tried once, and its 401 is the answer."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.post.return_value.__aenter__.return_value = _response(401)
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(401, text="ticket expired"),  # the request there
        _response(200, {"ok": 1}),  # the request once more, if it were sent
    ]

    with pytest.raises(ProxmoxAuthError):
        await pve.request("GET", "nodes")

    assert session.post.call_count == 1
    assert session.request.call_count == 4


@pytest.mark.asyncio
async def test_a_token_refused_on_the_next_host_is_final():
    """A token has nothing to log in again with, wherever the 401 comes from."""
    session = AsyncMock(spec=aiohttp.ClientSession)
    pve = ProxmoxVE(
        session=session,
        host="192.0.2.1",
        user="root@pam",
        token_name="ha",
        token_value="secret",
    )
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(401, text="no such token"),  # the request there
        _response(200, {"ok": 1}),  # the request once more, if it were sent
    ]

    with pytest.raises(ProxmoxAuthError):
        await pve.request("GET", "nodes")

    assert pve.host == "192.0.2.2"
    assert session.request.call_count == 4
    session.post.assert_not_called()


@pytest.mark.asyncio
async def test_a_login_that_meets_a_dead_host_moves_like_a_renewal():
    """The 401 was the host's last word, and the login after it finds nobody.

    The login goes to the host itself, so its failure is proof enough. The
    command behind it was refused, not run - however the login broke, it
    is sent on the node the client moved to.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    granted = session.post.return_value.__aenter__.return_value
    session.post.return_value.__aenter__.side_effect = [
        aiohttp.ServerDisconnectedError(),  # the login on host 1
        granted,  # the login on host 2
    ]
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),  # the command, refused
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, "UPID:pve2:shutdown"),  # the command there
    ]

    task = await pve.request("POST", "nodes/pve/qemu/100/status/shutdown")

    assert task == "UPID:pve2:shutdown"
    assert pve.host == "192.0.2.2"
    logins = [call.args[0] for call in session.post.call_args_list]
    assert logins == [
        "https://192.0.2.1:8006/api2/json/access/ticket",
        "https://192.0.2.2:8006/api2/json/access/ticket",
    ]
    methods = [call.kwargs["method"] for call in session.request.call_args_list]
    assert methods == ["POST", "GET", "POST"]


@pytest.mark.asyncio
async def test_a_login_refused_for_its_certificate_moves_nowhere():
    """A certificate that does not verify is reported from the login as well."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.post.return_value.__aenter__.side_effect = (
        aiohttp.ClientConnectorCertificateError(
            _connection_key(), ssl.SSLCertVerificationError("self-signed certificate")
        )
    )
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),  # the request, refused
        _response(200, {"version": "9.2"}),  # host 2, if it were asked
    ]

    with pytest.raises(ProxmoxSSLError):
        await pve.request("GET", "nodes")

    assert pve.host == "192.0.2.1"
    assert session.request.call_count == 1


@pytest.mark.asyncio
async def test_a_host_lost_right_after_the_login_is_left_too():
    """A read repeated with the new ticket fails over like the first attempt."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),  # the read, refused
        aiohttp.ClientConnectionError("refused"),  # the read with the new ticket
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, {"ok": 1}),  # the read there
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}

    assert pve.host == "192.0.2.2"
    assert session.post.call_count == 1


@pytest.mark.asyncio
async def test_a_command_cut_off_after_the_login_is_not_sent_again():
    """The rule for a command holds for the attempt that follows a login too."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),  # the command, refused
        aiohttp.ServerDisconnectedError(),  # the command again: sent, then nothing
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, "UPID:pve2:shutdown"),  # the command a third time, if sent
    ]

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("POST", "nodes/pve/qemu/100/status/shutdown")

    assert pve.host == "192.0.2.2"
    methods = [call.kwargs["method"] for call in session.request.call_args_list]
    assert methods == ["POST", "POST", "GET", "GET"]


@pytest.mark.asyncio
async def test_a_request_moves_once():
    """Where the node it moved to fails as well, the request is done trying."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        aiohttp.ClientConnectionError("refused"),  # the request there
        aiohttp.ClientConnectionError("refused"),  # host 2, if it were asked
        _response(200, {"version": "9.2"}),  # host 3, if it were asked
        _response(200, {"ok": 1}),  # the request there, if it were sent
    ]

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes")

    assert pve.host == "192.0.2.2"
    assert session.request.call_count == 4


@pytest.mark.asyncio
async def test_a_command_never_delivered_after_the_login_goes_to_the_next_host():
    """Refused once and never connected the second time: it has not run yet."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),  # the command, refused
        _never_connected(),  # the command again: no connection to send it on
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, "UPID:pve2:shutdown"),  # the command there
    ]

    task = await pve.request("POST", "nodes/pve/qemu/100/status/shutdown")

    assert task == "UPID:pve2:shutdown"
    assert pve.host == "192.0.2.2"
    assert session.post.call_count == 1
    methods = [call.kwargs["method"] for call in session.request.call_args_list]
    assert methods == ["POST", "POST", "GET", "GET", "POST"]


@pytest.mark.asyncio
async def test_a_login_lost_on_the_next_host_too_is_reported():
    """The login moves once; a second node that does not take it ends the request."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    granted = session.post.return_value.__aenter__.return_value
    session.post.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the login on host 1
        aiohttp.ClientConnectionError("refused"),  # the login on host 2
        granted,  # the login on host 3, if it were made
    ]
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),  # the request, refused
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(200, {"version": "9.2"}),  # host 3, if it were asked
    ]

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes")

    assert pve.host == "192.0.2.2"
    assert session.post.call_count == 2
    assert session.request.call_count == 2


@pytest.mark.asyncio
async def test_a_login_after_a_move_does_not_move_again():
    """The request has moved already; a login that fails there is the answer."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    session.post.return_value.__aenter__.side_effect = aiohttp.ClientConnectionError(
        "refused"
    )
    session.request.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the request
        aiohttp.ClientConnectionError("refused"),  # host 1 is gone
        _response(200, {"version": "9.2"}),  # host 2 answers
        _response(401, text="ticket expired"),  # the request there
        _response(200, {"version": "9.2"}),  # host 3, if it were asked
    ]

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes")

    assert pve.host == "192.0.2.2"
    assert session.post.call_count == 1
    assert session.request.call_count == 4


@pytest.mark.asyncio
async def test_a_burst_of_logins_moves_once():
    """Every request of a burst is refused, and every login finds the host gone."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    granted = _response(200, {"ticket": "t2", "CSRFPreventionToken": "c2"})

    async def login() -> AsyncMock:
        attempt = session.post.call_count
        await asyncio.sleep(0)  # the other request gets as far as this one
        if attempt <= 2:
            raise aiohttp.ClientConnectionError("refused")  # both, on host 1
        return granted

    session.post.return_value.__aenter__.side_effect = login
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),  # one request, refused
        _response(401, text="ticket expired"),  # and the other
        _response(200, {"version": "9.2"}),  # host 2 answers, asked once
        _response(200, {"ok": 1}),  # one request there
        _response(200, {"ok": 1}),  # and the other
    ]

    answers = await asyncio.gather(
        pve.request("GET", "nodes"), pve.request("GET", "nodes")
    )

    assert answers == [{"ok": 1}, {"ok": 1}]
    assert pve.host == "192.0.2.2"
    urls = [call.kwargs["url"] for call in session.request.call_args_list]
    assert urls == [
        "https://192.0.2.1:8006/api2/json/nodes",
        "https://192.0.2.1:8006/api2/json/nodes",
        "https://192.0.2.2:8006/api2/json/access/ticket",
        "https://192.0.2.2:8006/api2/json/nodes",
        "https://192.0.2.2:8006/api2/json/nodes",
    ]


@pytest.mark.asyncio
async def test_a_request_that_moved_for_its_login_does_not_move_again():
    """The move the login took is the request's one move."""
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    granted = session.post.return_value.__aenter__.return_value
    session.post.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the login on host 1
        granted,  # the login on host 2
    ]
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),  # the request, refused
        _response(200, {"version": "9.2"}),  # host 2 answers
        aiohttp.ClientConnectionError("refused"),  # the request there
        aiohttp.ClientConnectionError("refused"),  # host 2, if it were asked
        _response(200, {"version": "9.2"}),  # host 3, if it were asked
        _response(200, {"ok": 1}),  # the request there, if it were sent
    ]

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes")

    assert pve.host == "192.0.2.2"
    assert session.request.call_count == 3


@pytest.mark.asyncio
async def test_a_move_in_the_renewal_is_the_one_move():
    """A request whose renewal already moved is done trying when the next host fails.

    The renewal failed on host 1 and moved to host 2; the request then failed
    on host 2. It used to start counting afresh after the renewal and walk on
    to host 3 - two moves for one request.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    pve.auth.birth_time = time.monotonic() - 2 * pve.auth.renew_age
    login = _response(200, {"ticket": "t2", "CSRFPreventionToken": "c2"})
    session.post.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # renewal on host 1
        login,  # renewal on host 2
    ]
    session.request.return_value.__aenter__.side_effect = [
        _response(200, {"version": "9.2"}),  # version probe on host 2
        aiohttp.ClientConnectionError("refused"),  # the request on host 2
        aiohttp.ClientConnectionError("refused"),  # host 2 asked again, if it were
        _response(200, {"version": "9.2"}),  # host 3, if it were asked
        _response(200, {"ok": 1}),  # the request there, if it were sent
    ]

    with pytest.raises(ProxmoxConnectionError):
        await pve.request("GET", "nodes")

    assert pve.host == "192.0.2.2"
    assert session.request.call_count == 2


@pytest.mark.asyncio
async def test_a_login_that_fails_is_answered_from_where_it_was_made():
    """The login goes to the host the client is on by then, and that host is left.

    A 401 came from host 1, and meanwhile another request moved the client
    to host 2. The login there finds nobody. Handing the failover host 1
    made it take the earlier move for this one, and log in on host 2 again
    instead of trying host 3.
    """
    pve, session = _client_with_session()
    pve.learn_hosts(["192.0.2.2", "192.0.2.3"])
    granted = session.post.return_value.__aenter__.return_value
    session.post.return_value.__aenter__.side_effect = [
        aiohttp.ClientConnectionError("refused"),  # the login on host 2
        granted,  # the login on host 3
    ]
    answered = 0

    async def answer() -> AsyncMock:
        nonlocal answered
        answered += 1
        if answered == 1:  # the request on host 1, while another one moves
            assert await pve.failover(verify_current=False)
            return _response(401, text="ticket expired")
        if answered in (2, 3):  # host 2 for that move, host 3 for this one
            return _response(200, {"version": "9.2"})
        return _response(200, {"ok": 1})  # the request on host 3

    session.request.return_value.__aenter__.side_effect = answer

    assert await pve.request("GET", "nodes") == {"ok": 1}

    assert pve.host == "192.0.2.3"
    logins = [call.args[0] for call in session.post.call_args_list]
    assert logins == [
        "https://192.0.2.2:8006/api2/json/access/ticket",
        "https://192.0.2.3:8006/api2/json/access/ticket",
    ]


@pytest.mark.asyncio
async def test_a_client_without_a_timeout_still_bounds_its_probe():
    """A probe never runs without a limit, whatever the client was given.

    With a timeout of 0 aiohttp waits for ever. A host that accepts the
    connection and then says nothing held the switch lock that long, and
    every request behind it.
    """
    session = AsyncMock(spec=aiohttp.ClientSession)
    pve = ProxmoxVE(
        session=session,
        host="192.0.2.1",
        user="root@pam",
        token_name="ha",
        token_value="secret",
        timeout=0,
    )
    pve.learn_hosts(["192.0.2.2"])
    session.request.return_value.__aenter__.return_value = _response(
        200, {"version": "9.2"}
    )

    assert await pve.failover() is False  # the current host answers

    assert session.request.call_args.kwargs["timeout"].total == PROBE_TIMEOUT


@pytest.mark.asyncio
async def test_no_redirect_is_followed():
    """Proxmox does not redirect; a request that is sent elsewhere is not followed.

    A redirect means the request went out before the connection that then
    failed, and a command repeated on another node would run twice.
    """
    pve, session = _client_with_session()
    session.request.return_value.__aenter__.return_value = _response(200, {"ok": 1})

    await pve.request("POST", "nodes/pve/qemu/100/status/shutdown")

    assert session.request.call_args.kwargs["allow_redirects"] is False


@pytest.mark.asyncio
async def test_a_redirect_is_raised_like_any_other_status():
    """A 3xx is not followed, and comes back as the API error it is."""
    pve, session = _client_with_session()
    session.request.return_value.__aenter__.return_value = _response(302, text="moved")

    with pytest.raises(ProxmoxAPIError) as raised:
        await pve.request("GET", "nodes")

    assert raised.value.status == 302


@pytest.mark.asyncio
async def test_the_login_follows_no_redirect():
    """The password, and the one-time code after it, are not sent on behind a redirect."""
    session = AsyncMock(spec=aiohttp.ClientSession)
    first = _response(
        200, {"ticket": "half", "CSRFPreventionToken": "c1", "NeedTFA": 1}
    )
    second = _response(200, {"ticket": "t1", "CSRFPreventionToken": "c1"})
    session.post.return_value.__aenter__.side_effect = [first, second]
    auth = ProxmoxHTTPAuth(
        "root@pam", "secret", otp="123456", base_url="https://mock", session=session
    )

    await auth.async_init()

    assert [call.kwargs["allow_redirects"] for call in session.post.call_args_list] == [
        False,
        False,
    ]


@pytest.mark.asyncio
async def test_the_probe_goes_the_way_every_request_goes():
    """The probe is an ordinary single attempt, only without credentials.

    Asked past `_request_once`, it was invisible to anything that stands in
    for that one call - a consumer's test double included - and carried a
    copy of its headers, timeout and error handling.
    """
    pve, _ = _client_with_session()
    calls: list[tuple[str, str, dict[str, Any]]] = []

    async def once(method: str, path: str, *args: Any, **kwargs: Any) -> Any:
        calls.append((method, path, kwargs))
        return None

    pve._request_once = once  # noqa: SLF001

    assert await pve.failover() is False  # the current host answers

    assert calls == [
        (
            "GET",
            "access/ticket",
            {
                "timeout": min(PROBE_TIMEOUT, pve.timeout),
                "base_url": "https://192.0.2.1:8006/api2/json",
                "credentials": False,
            },
        )
    ]
