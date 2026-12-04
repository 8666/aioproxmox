# Falling back to another node

Every request goes to one host, and that host's `pveproxy` answers for the
whole cluster: a path names a node, and what is not the host's own is
forwarded. So the host being down takes the cluster with it — which is why
this client keeps a list of the others and moves when it has to.

## The list

`learn_hosts_from_cluster()` reads `cluster/status` and remembers the
address every node joined the cluster on. `learn_hosts()` takes addresses
from anywhere else, for a consumer that has its own, better source — one it
stored from an earlier session, or one the user typed. The configured host
stays first in the list, whatever is added.

Addresses are kept the way the configured host is — without a port, an IPv6
address in brackets — so one host spelled two ways is one entry. A name and
the address behind it are still two: a host configured by name shows up
again by its address once the client has moved and another node lists it.
That costs one more probe in a round, and nothing else.

Adding is the default because a list that only grows cannot lose an address
that is still good. A caller with a fresh membership list can pass
`replace=True` instead: a cluster that was reduced, or split into standalone
servers, otherwise keeps its former peers for good, and an address that once
belonged to a peer can by then answer for a machine of its own. Replacing
keeps the configured host and the host in use — the latter even when the
cluster does not name it, since dropping the address you are talking to
would be absurd. It is for answers that name nodes; an empty or unreadable
one is no evidence that anything was removed, and that judgement belongs to
the caller.

A host that was known and is named again keeps its place in the list.
`cluster/status` names the nodes in a different order from one call to the
next, and the order of the list is the order they are tried in - and what a
caller that stores the list compares against.

Two limits are worth knowing, and neither is the client's to solve. The
addresses in `cluster/status` are corosync's; a cluster with a separate
cluster network answers there and nowhere Home Assistant can reach. And
with certificate verification on, a fallback node has to present a
certificate valid for that address, which per-node certificates are not.

## When it moves

`failover()` asks the current host `access/ticket` before it switches. Proxmox
answers that to anyone, and the host answers it itself rather than
forwarding it — so it separates the two things a failed request
can mean:

- the host is gone, and another node has to serve the request;
- the host is fine and the request is not: a guest or a storage on a node
  that is down, where `pveproxy` fails the connection or answers `595 No
  route to host` on that node's behalf.

Without that question the second case reads as the first, and the client
walks the cluster — each request switching one host further, repeating the
same doomed read, with nothing to fix at the end of it. On a cluster of two
the walk lands on the node that is down.

A request that failed on a host the client has already left is repeated
without any of that: `request()` remembers the host it was on and passes
it as `from_host`, and where that is no longer the host in use, another
request has moved on already. Otherwise a burst - and a consumer with
forty coordinators polls in bursts - would have every request either walk
one more node or fail for a cycle while the new host answers the probe.

Each host is asked `access/ticket` - the current one whether it is still
there, a candidate whether it can take over. Proxmox answers that to
anyone, at once, so the probe carries no credentials: neither the ticket
nor a token goes to an address nobody has heard from yet, which with
`verify_ssl` off could be anything that took over a reused address.
`version` without credentials would do as well, but Proxmox holds every
`401` back for about three seconds, and a probe ends sooner than that.

Only a Proxmox answer counts: `200` with a JSON body. A web page, another status, a connection that fails or one that
never answers means the host is not there. A probe gets `PROBE_TIMEOUT` or the client's own
`timeout`, whichever is shorter: it runs after a request has already
waited that out, and with a long timeout a cluster of four would otherwise
spend minutes establishing what it could say in seconds. A client with no
`timeout` of its own (`0`) still probes with `PROBE_TIMEOUT`: the probe runs
under the switch lock, and a host that accepts the connection and then
says nothing would hold every request behind it.

Proxmox holds a `401` back for about three seconds - for a token it does
not know, a ticket that has run out and a login it refuses alike. A
`timeout` of three seconds or less ends before that answer comes, so the
refusal reads as a host that is silent, here and in any request. The
default of five leaves room for it.

A candidate is asked by its own address, and the client stays where it is
until one has answered. Only the requests that failed wait for that; the
others keep going to the host in use rather than to one nobody has heard
from yet. Where no candidate answers, the client has not moved at all.

The ticket renewal is the exception, and passes `verify_current=False`:
`access/ticket` is answered by the host itself, so a connection error there
is proof enough and there is nothing to ask again.

The first login is the same case: `connect()` leaves a configured host that
does not answer the login for the next one that does. It needs a list for
that, and before there is a session `cluster/status` cannot supply one - so
that is the consumer's part: `learn_hosts()` with what it kept from last
time, before `connect()`. A consumer that calls `auth.async_init()` itself
gets the bare login and does the same by hand: on a
`ProxmoxConnectionError`, `failover(verify_current=False)` and the login
again. `ProxmoxSSLError` is a `ProxmoxConnectionError` too, and `failover()`
is not shown the error it is called for - so that one is raised first:

```python
try:
    await pve.auth.async_init()
except ProxmoxSSLError:
    raise
except ProxmoxConnectionError:
    if not await pve.failover(verify_current=False):
        raise
    await pve.auth.async_init()
```

## What a consumer sees

`host` is the address in use, `hosts` the whole list in order. A switch is
logged as a warning naming both ends, every probe that came back empty at
debug level. Where no host answers, the original error is raised and the
consumer decides what that means.

`request()` repeats a read once on the new host. A command - anything that
is not a `GET` - is repeated only where the connection was never made: a
port that refused, an address with no route, a name that did not resolve. A
connection that broke or timed out after it was made may have delivered the
command, and a second `shutdown` or `vzdump` is worse than an error. So the
client still moves, the `ProxmoxConnectionError` is raised, and the next
call goes to the new host. Redirects are not followed - Proxmox does not
send any, and behind one the request would have gone out before the
connection that failed. A `3xx` is raised as a `ProxmoxAPIError` like any
other status. The login does not follow one either: its body carries the
password, the ticket or the one-time code.

With a password, a `401` is answered by logging in again, and that can
meet a move in one request. The ticket may be refused on the node the client
has just moved to: it logs in there and sends the request once more. Or the
login finds the host gone: it goes to the host itself, like the renewal, so
the client moves without asking again, logs in on the next node and sends
the request there - a command included, since the `401` means it was
refused, not run. A request logs in once and moves once, in whichever order
it needs to, and the ticket renewal before it counts: a renewal that moved
to another node or had to log in with the password has used that up. What
fails after that is raised. Requests that run into the same old ticket at
once - a burst after an outage - renew it and log in once between them;
the others wait for that and carry on with the new ticket. A login that
finds nobody is answered from the
host it was made on, which is not always the host the `401` came from:
another request may have moved the client in between. A password the next node
refuses is as final as on the first, and so is a `401` for a token - or
for a login with a one-time code (`otp`): the code was good for one login,
and neither a `401` nor a refused renewal sends it again.

A host that is switched off is met in one of two ways, depending on the
network and on the system the client runs on: as an address with no route,
where a command is repeated, or as a timeout, which says nothing about how
far the request got - there a command is raised, not repeated.

The client stays on the node it moved to until that one stops answering
too. It does not go back on its own when the configured host returns; a
new client starts there again.

What counts as "the host stopped" is a `ProxmoxConnectionError` - a
connection that failed or timed out. A certificate that does not verify
(`ProxmoxSSLError`) is left out on purpose: that host is there, and what is
wrong with it is for the user to hear about rather than for the next node
to cover up. Anything the host answered, a `401` (`ProxmoxAuthError`) or a
`595` (`ProxmoxNodeUnreachableError`, a forwarded node that is down)
included, is an answer and never moves the client.
