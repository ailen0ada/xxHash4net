# xxHash4net
C# implementation of [xxHash](https://github.com/Cyan4973/xxHash)

> [!WARNING]
> **This project is no longer maintained.** 1.2.1 is the final release.
> Please migrate to [System.IO.Hashing](https://www.nuget.org/packages/System.IO.Hashing),
> Microsoft's official package (supports `netstandard2.0`), which also provides XXH3 and XXH128.


[![NuGet version](https://badge.fury.io/nu/xxHash4net.svg)](https://badge.fury.io/nu/xxHash4net)

## Install

`PM > Install-Package xxHash4net`

## Usage
xxHash4net is succeeded class of `System.Security.Cryptography.HashAlgorithm`.

Easily replaced from other HashAlgorithm like MD5.

```cs
var hasher = xxHash64.Create();

var input = Encoding.UTF8.GetBytes("a");
var hash = BitConverter.ToUInt64(hasher.ComputeHash(input), 0);
// hash is 15154266338359012955
```

## Migrating to System.IO.Hashing

```cs
using System.IO.Hashing;

var input = Encoding.UTF8.GetBytes("a");
ulong hash = XxHash64.HashToUInt64(input);   // 15154266338359012955
// Streaming: var h = new XxHash64(); h.Append(chunk); ... h.GetCurrentHashAsUInt64();
```

Note: `System.IO.Hashing` returns hash bytes in big-endian order, while xxHash4net returns
them in machine (little-endian) order. Compare numeric values, not raw byte arrays.

## Changelog

- **1.2.1** — Fix incorrect hashes when input is fed in multiple chunks
  (`TransformBlock`, `CryptoStream`, `ComputeHash(Stream)` with short reads).
  One-shot `ComputeHash(byte[])` results are unchanged.

## License
BSD 2-clause license.