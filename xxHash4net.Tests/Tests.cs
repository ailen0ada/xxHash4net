using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Text;
using NUnit.Framework;
using RefXxHash32 = System.IO.Hashing.XxHash32;
using RefXxHash64 = System.IO.Hashing.XxHash64;

namespace System.Security.Cryptography.xxHash.Tests
{
    [TestFixture]
    public class Tests
    {
        private const string Lorem =
            "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Aliquam at erat vel nulla gravida convallis eget non quam orci aliquam.";

        private static readonly int[] ChunkSizes = { 1, 3, 7, 15, 16, 17, 31, 32, 33, 64, 100 };

        [TestCase("", 0x02CC5D05u)]
        [TestCase("a", 1426945110u)]
        [TestCase(Lorem, 165925826u)]
        public void Calculate32Test(string input, uint expected)
        {
            using var hasher = xxHash32.Create();
            var ret = BitConverter.ToUInt32(hasher.ComputeHash(Encoding.UTF8.GetBytes(input)), 0);
            Assert.That(ret, Is.EqualTo(expected));
        }

        [TestCase("", 0xEF46DB3751D8E999ul)]
        [TestCase("a", 15154266338359012955ul)]
        [TestCase(Lorem, 17860238105912946884ul)]
        public void Calculate64Test(string input, ulong expected)
        {
            using var hasher = xxHash64.Create();
            var ret = BitConverter.ToUInt64(hasher.ComputeHash(Encoding.UTF8.GetBytes(input)), 0);
            Assert.That(ret, Is.EqualTo(expected));
        }

        public static IEnumerable<int> Lengths()
        {
            for (var i = 0; i <= 130; i++) yield return i;
            yield return 1000;
            yield return 4097;
        }

        [TestCaseSource(nameof(Lengths))]
        public void OneShot32MatchesReference(int length)
        {
            var data = RandomBytes(length);
            using var hasher = xxHash32.Create();
            Assert.That(BitConverter.ToUInt32(hasher.ComputeHash(data), 0), Is.EqualTo(Ref32(data)));
        }

        [TestCaseSource(nameof(Lengths))]
        public void OneShot64MatchesReference(int length)
        {
            var data = RandomBytes(length);
            using var hasher = xxHash64.Create();
            Assert.That(BitConverter.ToUInt64(hasher.ComputeHash(data), 0), Is.EqualTo(Ref64(data)));
        }

        [TestCaseSource(nameof(Lengths))]
        public void Streaming32MatchesReference(int length)
        {
            var data = RandomBytes(length);
            var expected = Ref32(data);
            foreach (var chunk in ChunkSizes)
            {
                using var hasher = xxHash32.Create();
                var ret = BitConverter.ToUInt32(HashInChunks(hasher, data, chunk), 0);
                Assert.That(ret, Is.EqualTo(expected), $"chunk size {chunk}");
            }
        }

        [TestCaseSource(nameof(Lengths))]
        public void Streaming64MatchesReference(int length)
        {
            var data = RandomBytes(length);
            var expected = Ref64(data);
            foreach (var chunk in ChunkSizes)
            {
                using var hasher = xxHash64.Create();
                var ret = BitConverter.ToUInt64(HashInChunks(hasher, data, chunk), 0);
                Assert.That(ret, Is.EqualTo(expected), $"chunk size {chunk}");
            }
        }

        [Test]
        public void InstanceIsReusableAfterComputeHash()
        {
            var a = RandomBytes(77);
            var b = RandomBytes(45);
            using var hasher = xxHash64.Create();
            hasher.ComputeHash(a);
            Assert.That(BitConverter.ToUInt64(hasher.ComputeHash(b), 0), Is.EqualTo(Ref64(b)));
        }

        [Test]
        public void HonorsOffsetAndCount()
        {
            var data = RandomBytes(200);
            using var hasher = xxHash32.Create();
            var ret = BitConverter.ToUInt32(hasher.ComputeHash(data, 13, 150), 0);
            Assert.That(ret, Is.EqualTo(Ref32(data.AsSpan(13, 150).ToArray())));
        }

        private static byte[] HashInChunks(HashAlgorithm hasher, byte[] data, int chunk)
        {
            var offset = 0;
            while (data.Length - offset > chunk)
            {
                hasher.TransformBlock(data, offset, chunk, null, 0);
                offset += chunk;
            }
            hasher.TransformFinalBlock(data, offset, data.Length - offset);
            return hasher.Hash!;
        }

        private static byte[] RandomBytes(int length)
        {
            var buffer = new byte[length];
            new Random(length).NextBytes(buffer);
            return buffer;
        }

        private static uint Ref32(byte[] data) => BinaryPrimitives.ReadUInt32BigEndian(RefXxHash32.Hash(data));

        private static ulong Ref64(byte[] data) => BinaryPrimitives.ReadUInt64BigEndian(RefXxHash64.Hash(data));
    }
}
