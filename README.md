# @dodgy-cloud/oci-identity

Swamp behaviors for Oracle Cloud Infrastructure (OCI) identity, built for
service users that may do one thing only.

| Type                                    | What it manages                                                          |
| --------------------------------------- | ------------------------------------------------------------------------ |
| `@dodgy-cloud/oci-identity/compartment` | A compartment, at the tenancy root or inside another one                 |
| `@dodgy-cloud/oci-identity/group`       | A group, and a record of its members                                     |
| `@dodgy-cloud/oci-identity/policy`      | A policy: its statements, with the added and missing ones named on drift |
| `@dodgy-cloud/oci-identity/user`        | A user, which credential types it may have, and the groups it is in      |
| `@dodgy-cloud/oci-identity/api-key`     | An API signing key of a user; the private key is kept in the vault       |

Dynamic groups, other credential types and the features of identity domains
(apps, sign-on policies, federation) are not covered yet. In a tenancy with
identity domains, users and groups are those of the Default domain.

## Example: a user for one bucket

This user can run
[`@dodgy-cloud/oci-object-storage-datastore`](https://github.com/tgmux/swamp-oci-object-storage-datastore)
in one bucket and nothing else.

```yaml
# group: swamp-datastore-group
globalArguments:
  groupName: swamp-datastore
  description: May use the swamp datastore bucket
---
# policy: swamp-datastore-policy
globalArguments:
  policyName: swamp-datastore
  compartmentId: ocid1.compartment.oc1..aaaa
  description: Object access to the swamp datastore bucket, without deleting versions
  statements:
    - >-
        Allow group id ${{ data.latest("swamp-datastore-group", "group").attributes.id }}
        to inspect buckets in compartment id ocid1.compartment.oc1..aaaa
        where target.bucket.name = 'my-swamp'
    - >-
        Allow group id ${{ data.latest("swamp-datastore-group", "group").attributes.id }}
        to manage objects in compartment id ocid1.compartment.oc1..aaaa
        where all {target.bucket.name = 'my-swamp', any {request.permission = 'OBJECT_INSPECT',
        request.permission = 'OBJECT_READ', request.permission = 'OBJECT_CREATE',
        request.permission = 'OBJECT_OVERWRITE', request.permission = 'OBJECT_DELETE'}}
---
# user: swamp-datastore-user
globalArguments:
  userName: swamp-datastore
  description: Service user of the swamp datastore
  groupIds:
    - ${{ data.latest("swamp-datastore-group", "group").attributes.id }}
  capabilities:
    canUseApiKeys: true
    canUseConsolePassword: false
    canUseAuthTokens: false
    canUseSmtpCredentials: false
    canUseDbCredentials: false
    canUseCustomerSecretKeys: false
    canUseOAuth2ClientCredentials: false
---
# api-key: swamp-datastore-key
globalArguments:
  targetUserId: ${{ data.latest("swamp-datastore-user", "user").attributes.id }}
```

Run `create` on each, in that order. The permission list leaves out
`OBJECT_VERSION_DELETE`: with versioning on, whoever steals the key can hide or
overwrite objects, but the old versions stay.

## Example: a compartment inside another

```yaml
# compartment: prod-shop
globalArguments:
  compartmentName: shop
  parentId: ocid1.compartment.oc1..aaaa
  description: Production resources of the shop
```

Wire what goes in it with
`${{ data.latest("prod-shop", "compartment").attributes.id }}`. Moving a
compartment to another parent is not supported. `delete` asks OCI to delete it
and waits for the outcome, up to 10 minutes; OCI refuses while anything is left
in it, and goes on listing a deleted compartment long after.

## Authentication

Every type takes the same credential arguments:

| Argument                                                            | Meaning                                                                                                                                      |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `auth`                                                              | `api_key` (default), `security_token` (`oci session authenticate`), `instance_principal` or `resource_principal`. Defaults to `OCI_CLI_AUTH` |
| `configFile`, `profile`                                             | OCI config file and profile for `api_key` and `security_token`. Default `~/.oci/config`, `DEFAULT`                                           |
| `tenancyId`, `userId`, `fingerprint`, `privateKey` (+ `passphrase`) | An API key given directly instead of a config file. Set all four or none; wire the key from a vault                                          |
| `region`                                                            | Any subscribed region, used to look up the home region. Defaults to the profile's or the instance's                                          |
| `homeRegion`                                                        | The tenancy's home region; skips the lookup                                                                                                  |

These are the credentials that make the calls, so they need the right to manage
compartments, users, groups or policies. All calls go to the home region, the
only one that accepts identity changes.

## How the methods behave

- `create` adopts a resource of the same name as it is, with a warning that
  lists the drift. Run `update` to apply the settings.
- `update` sends only what differs, guarded by the resource's ETag. A setting
  left out is not managed, but one that is set is managed whole: `statements`,
  `groupIds` and `freeformTags` replace what is there.
- `delete` needs `confirm`: the resource's name, or the key's fingerprint. A
  user is first taken out of its groups. A group with users is refused.
- A deleted compartment, user or group keeps its `id` in the stored data, so
  that behaviors wired to it can still run their own `delete`.
- `sync` records `status: not_found` when there is no such resource, and `drift`
  otherwise. OCI's `NotAuthorizedOrNotFound` is an error, never absence.
- `email` is optional. A tenancy with identity domains asks for one only while
  its domain setting `primaryEmailRequired` is on. An email must be unique in
  the tenancy.
- OCI takes a few seconds to make new users, groups and policies known
  everywhere. Calls that follow a creation wait up to about 15 seconds for it. A
  new API key is refused (401) for some minutes, and access that was just
  granted can come and go for as long, so test a new key again before you
  distrust its policy.

## API keys

`api-key` `create` makes a 2048-bit RSA pair. The private key is written to the
vault as `privateKey` of the `key` data, before the public key is registered;
`status` holds the fingerprint and no secret. Running it again does nothing
while the key is live. To let no private key pass through swamp, give
`publicKey` instead.

OCI allows three keys per user, and a rotation needs room for one more.

To rotate a key:

1. Run `rotate`. It registers a new pair next to the old one, and waits until
   OCI has accepted the new key for a minute on end. That takes several minutes,
   10 at most. Then it puts the new pair in the `key` data, so whatever is wired
   to that data uses it from then on. `status` names the old key as
   `previousFingerprint`.
2. Move the clients that hold a copy of the key (an OCI config file, say). Both
   keys work. The key is tried in the home region only; others may lag behind.
3. Run `retire` with the old fingerprint as `confirm`. It refuses while swamp
   itself signs with the old key, or if the new one is not registered.

OCI is slow to notice both ends of this. It can still refuse the new key now and
then shortly after `rotate`, so let clients retry. And it went on accepting a
removed key for up to 5 minutes in tests: after a leak, count on that delay for
`retire` and `delete` alike.

Until OCI has accepted the new key it is kept apart, as `next`, and the current
one stays as it is. After an interrupted `rotate`, or one that gave up waiting,
run it again: it goes on with the same pair. A given `publicKey` cannot be
rotated: register the new one with a second `api-key` behavior, then `delete`
the first.

`delete` makes the key useless by removing it from the user, and removes swamp's
record of it. It works before or after the user is deleted. A user counts as
gone only if this behavior has known it and the tenancy's list of users lacks
it, so the credentials need the right to list users.

Neither `retire` nor `delete` removes private keys from the vault. The entries
end in `create-key-key-privateKey`, `rotate-key-key-privateKey` and
`rotate-key-next-privateKey`; list them with `swamp vault list-keys <vault>` and
remove dead ones with `swamp vault delete <vault> <key>`. After a rotation the
two `rotate` entries both hold the current key, and the data refers to
`rotate-key-key-privateKey`: do not remove that one.

## Development

```sh
deno check extensions/behaviors/*.ts
deno lint extensions/
deno test -A extensions/
```

The tests run against an in-memory fake; `sdk_test.ts` runs the real SDK with
`fetch` stubbed. No test calls OCI.

## Licence

MIT
