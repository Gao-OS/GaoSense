# os-gaosense-acl

Optional OPNsense 26.7 plugin source. This package adds three separately assignable privileges to
OPNsense's ACL catalog. It does not install GaoSense, create an account,
generate API credentials or assign any privilege.

| Privilege | Exact path used by GaoSense |
| --- | --- |
| GaoSense: Firmware status | `/api/core/firmware/status` |
| GaoSense: Service search | `/api/core/service/search` |
| GaoSense: Restart ntpd (optional, separate account) | `/api/core/service/restart/ntpd` |

The monitoring user needs the first two privileges. Leave the third unassigned
unless the operator deliberately enables NTP control. Give the restart privilege
alone to a separate API user. Never share keys between roles.

OPNsense matches the request URI, including any query string, against the
patterns. The XML omits the initial slash and includes no wildcards. Neither
a trailing slash nor a query string matches these entries. Grants from users
and groups are additive. Check all memberships before using a key.

**The ACL does not restrict HTTP methods.** Monitoring sends GET. The optional NTP action sends POST. An independent
client with the same key could POST to the firmware status path and trigger
a firmware probe. For mandatory GET-only access, enforce the method at a
trusted gateway and prevent direct access from the client to the appliance.
Do not grant the stock wildcards for System: Firmware or Status: Services.

## Build on a matching OPNsense builder

Use a disposable 26.7 builder with FreeBSD make, `/usr/local/sbin/pkg` and
a matching [plugins checkout](https://github.com/opnsense/plugins/tree/stable/26.7)
at `/usr/plugins`. From the GaoSense repository root, in a fresh builder,
stage the plugin alongside other sysutils plugins.

```sh
set -eu
target=/usr/plugins/sysutils/gaosense-acl
test -x /usr/local/sbin/pkg
test -f /usr/plugins/Mk/plugins.mk
test ! -e "$target"
cp -R opnsense/sysutils/gaosense-acl "$target"
cd "$target"
make check
make plist
make package
set -- work/pkg/os-gaosense-acl-*.pkg
test "$#" -eq 1
test -f "$1"
pkg info -l -F "$1"
```

Expect the ACL under
`/usr/local/opnsense/mvc/app/models/GaoOS/GaoSense/ACL/ACL.xml` and the
generated plugin version file. Inspect the generated scripts in `work/src`
before installation. The framework generates model and plugin refresh hooks.
The metadata uses `NOASSERTION` to avoid inheriting the framework's default
license. No license grant is implied. This is a local build recipe, with no
published package or automatic update channel.

## Verify in a disposable OPNsense VM

1. Snapshot the VM and keep console access. Install the reviewed local package
   with the lab's usual package process. Check that all three names appear in the
   privileges list.
2. Assign only the two monitoring grants to a dedicated local API user or its restricted
   group. Generate a key through the user manager and transfer the secret
   directly to the GaoSense service. Keep the management certificate trusted.
3. Verify that both exact GETs return HTTP 200 and JSON with the expected
   product and service data. Confirm the service list and version in GaoSense.
4. Verify that GET `/api/core/firmware/info` and GET
   `/api/core/service/search/` return HTTP 403. A 404 or transport
   error alone does not prove authorization failed. Use a disposable key for
   this test because the OPNsense denial log includes the API key identifier.
   Avoid mutating endpoints in negative tests.
5. Revoke the test key and remove both grants before removing the plugin or
   restoring the snapshot.

## Upstream contracts

- [Plugin build rules](https://github.com/opnsense/plugins/blob/stable/26.7/Mk/plugins.mk)
- [ACL discovery and URI matching](https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/models/OPNsense/Core/ACL.php)
- [Stock privileges](https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/models/OPNsense/Core/ACL/ACL.xml)
- [Firmware status method handling](https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/FirmwareController.php)
- [API authorization response](https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/controllers/OPNsense/Base/ApiControllerBase.php)
- [API authentication](https://docs.opnsense.org/development/how-tos/api.html)
