"""Tests for logging in again once a ticket has died."""

import asyncio
import time
from unittest.mock import AsyncMock

import aiohttp
import pytest

from aioproxmox import ProxmoxHTTPAuth, ProxmoxVE
from aioproxmox.exceptions import ProxmoxAPIError, ProxmoxAuthError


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


@pytest.mark.asyncio
async def test_a_401_mid_flight_logs_in_again_and_repeats_once():
    """The ticket died while the host was away; the password is still here."""
    pve, session = _client_with_session()
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),
        _response(200, {"ok": 1}),
    ]

    assert await pve.request("GET", "version") == {"ok": 1}
    assert pve.auth.pve_auth_ticket == "t2"
    assert session.post.call_count == 1


@pytest.mark.asyncio
async def test_a_refused_renewal_falls_back_to_the_password():
    """check_and_refresh: renewal with the ticket refused, login with the password works."""
    session = AsyncMock(spec=aiohttp.ClientSession)
    refused = AsyncMock()
    refused.status = 401
    granted = AsyncMock()
    granted.status = 200
    granted.json.return_value = {
        "data": {"ticket": "fresh", "CSRFPreventionToken": "c"}
    }
    session.post.return_value.__aenter__.side_effect = [refused, granted]

    auth = ProxmoxHTTPAuth(
        "root@pam", "secret", base_url="https://mock", session=session
    )
    auth.birth_time = time.monotonic() - 4000
    auth.pve_auth_ticket = "old"

    await auth.check_and_refresh("GET")

    assert auth.pve_auth_ticket == "fresh"
    # Second call used the password, not the old ticket.
    assert session.post.call_args_list[1].kwargs["data"]["password"] == "secret"


@pytest.mark.asyncio
async def test_a_wrong_password_still_raises():
    """A 401 that a fresh login does not cure is an authentication error."""
    pve, session = _client_with_session()
    refused = AsyncMock()
    refused.status = 401
    session.post.return_value.__aenter__.return_value = refused
    session.request.return_value.__aenter__.return_value = _response(401, text="no")

    with pytest.raises(ProxmoxAuthError):
        await pve.request("GET", "version")


@pytest.mark.asyncio
async def test_other_api_errors_are_not_retried():
    """A 403 is a 403; neither relogin nor failover applies."""
    pve, session = _client_with_session()
    session.request.return_value.__aenter__.return_value = _response(403, text="denied")

    with pytest.raises(ProxmoxAPIError):
        await pve.request("GET", "nodes")
    assert session.request.call_count == 1


@pytest.mark.asyncio
async def test_a_ticket_refused_again_after_the_login_is_reported():
    """One login per request: a 401 with the fresh ticket is the answer."""
    pve, session = _client_with_session()
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),
        _response(401, text="permission check failed"),
        _response(200, {"ok": 1}),  # a third attempt, if it were made
    ]

    with pytest.raises(ProxmoxAuthError):
        await pve.request("GET", "version")

    assert session.post.call_count == 1
    assert session.request.call_count == 2


@pytest.mark.asyncio
async def test_a_login_in_the_renewal_is_the_one_login():
    """A request whose renewal had to log in does not log in a second time.

    The renewal was refused and the password let the client in. When the
    request then gets a 401 all the same, that is the answer - sending the
    password again would only add an authentication failure to the log.
    """
    pve, session = _client_with_session()
    pve.auth.birth_time = time.monotonic() - 2 * pve.auth.renew_age
    granted = _response(200, {"ticket": "t2", "CSRFPreventionToken": "c2"})
    session.post.return_value.__aenter__.side_effect = [
        _response(401),  # the renewal with the old ticket, refused
        granted,  # the login with the password
        granted,  # a second login, if it were made
    ]
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="permission check failed"),  # the request
        _response(200, {"ok": 1}),  # the request once more, if it were sent
    ]

    with pytest.raises(ProxmoxAuthError):
        await pve.request("GET", "nodes")

    assert session.post.call_count == 2
    assert session.request.call_count == 1


@pytest.mark.asyncio
async def test_a_renewal_with_the_ticket_leaves_the_login_to_the_request():
    """A renewal that needed no password leaves the request its one login."""
    pve, session = _client_with_session()
    pve.auth.birth_time = time.monotonic() - 2 * pve.auth.renew_age
    granted = _response(200, {"ticket": "t2", "CSRFPreventionToken": "c2"})
    session.post.return_value.__aenter__.side_effect = [
        granted,  # the renewal with the old ticket
        granted,  # the login after the 401
    ]
    session.request.return_value.__aenter__.side_effect = [
        _response(401, text="ticket expired"),  # the request
        _response(200, {"ok": 1}),  # and again, after the login
    ]

    assert await pve.request("GET", "nodes") == {"ok": 1}
    assert session.post.call_count == 2


@pytest.mark.asyncio
async def test_a_burst_after_an_outage_logs_in_once():
    """Requests that all find the ticket expired renew and log in once between them.

    Each used to renew the old ticket itself and, refused, send the
    password: five requests, five refused renewals and five logins in the
    node's log - what fail2ban counts.
    """
    pve, session = _client_with_session()
    pve.auth.birth_time = time.monotonic() - 2 * pve.auth.renew_age
    granted = _response(200, {"ticket": "t2", "CSRFPreventionToken": "c2"})

    async def ticket_request() -> AsyncMock:
        await asyncio.sleep(0)  # the others get as far as this one
        if session.post.call_count == 1:
            return _response(401)  # the renewal with the old ticket
        return granted  # the login with the password

    session.post.return_value.__aenter__.side_effect = ticket_request
    session.request.return_value.__aenter__.return_value = _response(200, {"ok": 1})

    answers = await asyncio.gather(*(pve.request("GET", "nodes") for _ in range(5)))

    assert answers == [{"ok": 1}] * 5
    assert session.post.call_count == 2


@pytest.mark.asyncio
async def test_a_burst_of_401s_logs_in_once():
    """Requests refused together send the password once; the rest repeat with it."""
    pve, session = _client_with_session()
    pve.auth.pve_auth_ticket = "t1"
    refused = 0

    async def answer() -> AsyncMock:
        nonlocal refused
        if pve.auth.pve_auth_ticket == "t1":
            refused += 1
            await asyncio.sleep(0)  # all three are refused before any logs in
            return _response(401, text="ticket expired")
        return _response(200, {"ok": 1})

    session.request.return_value.__aenter__.side_effect = answer

    answers = await asyncio.gather(*(pve.request("GET", "nodes") for _ in range(3)))

    assert answers == [{"ok": 1}] * 3
    assert refused == 3
    assert session.post.call_count == 1


@pytest.mark.asyncio
async def test_a_login_another_request_has_made_is_not_repeated():
    """Relogin with the refused ticket does nothing once the client holds a new one."""
    pve, session = _client_with_session()
    pve.auth.pve_auth_ticket = "t2"  # another request has logged in

    await pve.auth.relogin(stale_ticket="t1")

    session.post.assert_not_called()


@pytest.mark.asyncio
async def test_the_one_time_code_itself_is_sent():
    """The second step of a two-factor login carries the code, not True.

    `ProxmoxVE` handed the auth `bool(otp)`, so the second step sent
    "totp:True" and two-factor login never worked.
    """
    session = AsyncMock(spec=aiohttp.ClientSession)
    first = _response(
        200, {"ticket": "half", "CSRFPreventionToken": "c1", "NeedTFA": 1}
    )
    second = _response(200, {"ticket": "t1", "CSRFPreventionToken": "c1"})
    session.post.return_value.__aenter__.side_effect = [first, second]
    pve = ProxmoxVE(
        session=session,
        host="192.0.2.1",
        user="root@pam",
        password="secret",
        otp="123456",
    )

    await pve.auth.async_init()

    assert session.post.call_args_list[1].kwargs["data"]["password"] == "totp:123456"
    assert pve.auth.pve_auth_ticket == "t1"


def _two_factor_client() -> tuple[ProxmoxVE, AsyncMock]:
    """Return a client logged in with a one-time code."""
    pve, session = _client_with_session()
    assert isinstance(pve.auth, ProxmoxHTTPAuth)
    pve.auth.otp = "123456"
    return pve, session


@pytest.mark.asyncio
async def test_a_401_with_two_factor_login_is_final():
    """A spent one-time code is not sent again; the 401 is the answer."""
    pve, session = _two_factor_client()
    session.request.return_value.__aenter__.return_value = _response(
        401, text="ticket expired"
    )

    with pytest.raises(ProxmoxAuthError):
        await pve.request("GET", "nodes")

    session.post.assert_not_called()


@pytest.mark.asyncio
async def test_a_refused_renewal_with_two_factor_login_is_final():
    """A renewal refused after a long outage is not followed by a login."""
    pve, session = _two_factor_client()
    pve.auth.birth_time = time.monotonic() - 2 * pve.auth.renew_age
    session.post.return_value.__aenter__.return_value = _response(401)

    with pytest.raises(ProxmoxAuthError):
        await pve.request("GET", "nodes")

    assert session.post.call_count == 1  # the renewal, and no login after it
    session.request.assert_not_called()


@pytest.mark.asyncio
async def test_relogin_with_two_factor_login_says_why():
    """Asked by hand, relogin explains instead of sending a spent code."""
    pve, session = _two_factor_client()

    with pytest.raises(ProxmoxAuthError, match="one-time code"):
        await pve.auth.relogin()

    session.post.assert_not_called()
