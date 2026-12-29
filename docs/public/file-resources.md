# File-manager volumes and resource reads

The file manager uses its own `ResourceVolumeId`, independent of synchronization
folder IDs. `client.files().resource_volumes` reads actual mounted volumes and preserves
their backend kind, display name and locator. A locator may be a target native
filesystem path or storage-backend address. It is never opened automatically
on the controller. Errors and unknown schemas are not converted to empty lists.

`ResourcePath` binds a logical relative path to one volume with explicit target
syntax. Parse a `RelativeSubpath` and pass the volume and target `PathStyle`
to `ResourcePath::relative`. Append individual names with a `PathSegment`.
Windows device names, drive/stream syntax and invalid filename characters are
refused; Unix backslashes and non-NUL control filenames are retained. Dot,
parent, rooted and empty components are refused without lexical normalization.
URL components are encoded once, retaining literal percent signs and Unicode.

```rust,no_run
use verysync_sidecar::{files::{ResourceInfo, ResourcePath, ResourceVolumeId, ResourceChecksum},
    Client, RelativeSubpath, PathStyle};
async fn inspect(client: &Client, volume: ResourceVolumeId) -> verysync_sidecar::Result<(ResourceInfo, String)> {
    let relative = RelativeSubpath::parse("reports/二 空格 %.txt")?;
    let path = ResourcePath::relative(volume, PathStyle::Unix, &relative)?;
    let metadata = client.files().resource_info(&path).await?;
    let digest = client.files().resource_checksum(&path, ResourceChecksum::Sha256).await?;
    Ok((metadata, digest))
}
```

For the Unix target above, pass the literal file name without URL escaping.
The result pairs metadata with a 64-digit hexadecimal SHA-256. The two
reads can see different versions if another writer changes the file.

Select a volume from the actual list and verify it belongs to the caller's
intended target. Native syntax must match the connected target. These input
guards do not establish a filesystem jail: server mounts, permissions, symbolic
links and external writers remain target-side concerns. Do not use returned
names or locators as trusted local output paths.

`files().resource_info` returns native size/mode snapshots, the original timestamp
string, directory entries, optional inline text and retained unknown metadata.
Missing/null `items` is distinct from an actual empty directory. File responses
can include text, so the management response-byte limit also applies to content.
An oversized or malformed response is an error. Reads never write controller
files, follow a redirect or silently retry a state-changing action.

`files().resource_checksum` requests MD5, SHA-1, SHA-256 or SHA-512 from the engine and
requires the selected digest's actual hexadecimal length. MD5/SHA-1 remain
compatibility checksums. Digest snapshots do not authenticate an external
writer or establish that synchronization/transfer completed. Missing digests
retain the bounded private response diagnostic and are not empty successes.
Metadata/path Debug output omits names, content and private mount information.

`files().resource_file_state` reads one regular file's reported length and full
SHA-256. A native 404 records absence. Read permission errors and malformed
digests remain errors.

`files().resource_thumbnail` reads the native `inline=true` preview and returns its
actual image Content-Type and complete bounded bytes in `ResourcePreview`.
Empty responses and responses not advertised as image content are errors.
The SDK does not decode or resize images itself. The engine may populate its
own preview cache. Size/encoding and source-format availability are native
conditions; no fixed output dimensions are promised.

```rust,no_run
use verysync_sidecar::{
    files::ResourcePreview,
    files::{ResourcePath, ResourceVolumeId},
    Client, PathStyle, RelativeSubpath,
};

async fn preview(
    client: &Client,
    volume: ResourceVolumeId,
) -> verysync_sidecar::Result<ResourcePreview> {
    let input = RelativeSubpath::parse("images/sample.png")?;
    let path = ResourcePath::relative(volume, PathStyle::Unix, &input)?;
    client.files().resource_thumbnail(&path).await
}
```

The native scenarios use only synthetic files under the isolated engine's own
profile mount. They verify root/directory/empty listings, actual text and byte
sizes, Unicode/literal-percent filenames, four independent expected checksums,
missing-file errors, retained data and normal owned exit. Unix additionally
checks an actual newline filename. Preview scenarios use distinct 512×256 PNG
inputs, returned raster dimensions/content and complete retained source bytes.
Remote storage mounts, other preview source formats,
streamed file transfer, mutations and version/history effects have separate
implementation and acceptance requirements; this read surface does not certify
those operations.
