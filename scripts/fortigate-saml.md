# FortiGate IKEv2 with browser SAML

This Linux helper opens the gateway's browser sign-in and supplies the
resulting temporary EAP credential to a private strongSwan daemon. The
identity provider still authenticates the user and enforces MFA.

## Requirements

- Python 3.9 or newer with the strongSwan VICI module
- A strongSwan build with this patch's `charon --pid-file`, `swanctl`, VICI, kernel-netlink,
  socket-default, EAP-Identity and EAP-MSCHAPv2
- RootlessKit, slirp4netns, iproute2 and a desktop browser
- socat if you enable an SSH relay

Run the helper as your desktop user. The system must permit RootlessKit
network namespaces and IPsec inside the namespace.

## Connect

Copy [fortigate-saml.conf](fortigate-saml.conf) to a private, mode-0600
`swanctl.conf`. Use a dedicated file with one named connection. Set
`remote_addrs` to the same gateway hostname passed on the command line.
Keep the client EAP settings in the `local` section. Configure the
gateway's IKE authentication, PSK, proposals and remote traffic selectors
using the standard `swanctl.conf` options.

```sh
python3 scripts/fortigate-saml.py \
    --config "$HOME/.config/fortigate/swanctl.conf" \
    --gateway vpn.example.org \
    --saml-port 1001 \
    --charon /usr/lib/ipsec/charon \
    --ssh 192.0.2.10
```

Set `--saml-port` to the configured FortiGate SAML port and choose the
`--charon` path for your distribution. For a private certificate
authority, pass its CA bundle with `--ca-file`. The client checks the
server certificate and HTTPS origin before opening the browser.

The helper prints a private UNIX socket for each `--ssh` target allowed
by the negotiated traffic selectors. Use the printed path in OpenSSH:

```sh
ssh -o 'ProxyCommand=socat - UNIX-CONNECT:/path/printed/by/the/client' user@192.0.2.10
```

The private network namespace owns the tunnel routes. The main network
namespace keeps its existing gateway and DNS. Press Ctrl-C to disconnect.
A new authentication session is required after disconnecting.

This helper was designed for compatible FortiGate IKEv2 dial-up profiles
that provide browser SAML and temporary EAP credentials. The optional
`fortinet_network_id` setting in `swanctl.conf` requires the companion
Network ID patch until it is available in a strongSwan release.
