===============
qvm-connect-udp
===============

NAME
====
qvm-connect-udp - forward a local UDP port to one UDP service in another qube

SYNOPSIS
========
| qvm-connect-udp [LOCALPORT]:QUBE:PORT

DESCRIPTION
===========
Bind 127.0.0.1:LOCALPORT in the calling qube. Forward datagrams to
127.0.0.1:PORT in QUBE using qubes.ConnectUDP+PORT. No NetVM is needed
for this link. If LOCALPORT is empty, use PORT; if QUBE is empty, let
qrexec policy select the target. Use decimal ports from 1 to 65535
without leading zeros.

The listener runs in the foreground. Stop it with Ctrl-C. All local
senders share one qrexec call. Each sender (address and port) gets its own
source port in the target, and the replies the target service returns for
that source port. Right after it reads a sender's first datagram, the
listener notes which socket holds the sender's address, and before it sends
replies it checks that this socket still holds it. Once a sender closes its
socket, another socket that binds the same port gets none of the sender's
replies, apart from replies sent within about a millisecond of the change
or answering datagrams sent just before it. The new socket gets a place of
its own when it sends after a pause of 10 ms or more, or once a reply finds
it in the old socket's place; datagrams it sends before that can go
unanswered.
When the kernel's socket diagnostics (sock_diag) are missing or fail,
replies go to the address, as with plain UDP. Up to 256 senders can use a
listener at the same time. A
sender's place is freed after 60 seconds without traffic, or about a second
after it closes its socket. The minute does not run out while a datagram of
the sender is still on its way to the service or a reply to it is still
arriving, however slowly, and time while the listener's qube is paused
counts as at most a second. A new sender waits up to a second for a free
place; after that its datagrams are dropped. Replies that arrive while a
sender's place is being freed are dropped. This is IPv4 loopback
forwarding, not an IP tunnel or a SOCKS5 implementation.

A source port that a sender's place used is passed over for at least 60
seconds, as TCP keeps a closed port in TIME-WAIT, so that a reply that comes
up to a minute late normally does not reach another sender. The services of a user share a table of such ports
in the user's runtime directory; without that directory each service passes
over only its own. When no unused port turns up after a few tries, the
port closed longest ago among those tried is used. Only datagrams from 127.0.0.1:PORT count as
replies.

DELIVERY
========
Datagrams are not dropped because a receiver is briefly busy. In both
directions the forwarder checks how full the receiver's socket buffer is and
sends only what fits. The rest waits, within fixed limits, until the
receiver has read. A receiver that reads nothing for 250 ms gets its
datagrams anyway, and its kernel drops what does not fit, as it would
without the forwarder. Datagrams beyond the limits are dropped, as UDP
allows.

DNS EXAMPLE
===========
To let ``work`` use a DNS resolver listening on 127.0.0.1:53 in ``resolver``,
put this rule in ``/etc/qubes/policy.d/30-connect-udp.policy`` in dom0::

    qubes.ConnectUDP +53 work resolver allow

Then run in ``work``::

    qvm-connect-udp 1053:resolver:53

In another terminal in ``work``, query ``dig @127.0.0.1 -p 1053 example.org``.
This forwards UDP only, not DNS over TCP. Any process in ``work`` can use
the listener. No allow rule is installed, and the default policy denies
qubes.ConnectUDP. Grant only the service port needed; a wildcard argument
would expose every UDP service reachable at 127.0.0.1 in the target, and
those services see a local sender.

The policy decides once per call, not once per sender: an ``ask`` rule
prompts when the listener starts its call, and every sender of the listener
then uses that call. A target of ``@dispvm`` starts one disposable for
the listener, shared by its senders. If a call ends without a reply, the
listener waits a second before the next one. A closed UDP port in the
target does not end the call. Datagrams wait while qrexec sets up the call,
however long an ``ask`` prompt or a disposable takes. Once the service has
sent anything, the call ends if it sends nothing at all for ten seconds
while something waits for it: datagrams it has not taken or not reported
handling, or the confirmation of a closed sender's place. Replies count, however slowly they
arrive. Time while
the listener's qube is paused counts as at most a second. The next datagram
starts a new call.

The target qube decides which replies come back. A sender gets only what the
target labels as its replies; a compromised target can send any sender
anything, as it can over any other service.

WIRE FORMAT
===========
In each direction each datagram is a frame: a one-byte association id (0 to
255), a two-byte payload length in network byte order (0 to 65507), then the
payload. Length 0xffff instead of a payload closes the association (from the
listener) or confirms that close (from the service). The service confirms
each close exactly once, and nothing of that association follows the
confirmation. The listener gives an id to a new sender only after its
previous close is confirmed, and ends the call if the service confirms a
close that is still in the listener's queue. From the service only, id 0
with length 0xfffe is followed by an eight-byte count in network byte order:
how many bytes of the stream the service has handled. The service sends 0
when it starts, then a growing count while it works through its input, and
the same count again while a datagram is still arriving: within a second of
more of it coming in, and at most once a second. A count that goes back, or
exceeds what the listener sent, ends the call.
Lengths from 65508 to 65533, a progress report from the listener, and
incomplete frames are invalid. The
destination port is taken only from the service argument, never from the
frames.
