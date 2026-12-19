using System;

namespace System.Security.Cryptography.xxHash
{
    internal static class ByteArrayExtensions
    {
        public static uint RotateLeft(this uint operand, int shiftCount)
        {
            shiftCount &= 0x1f;
            return (operand << shiftCount) | (operand >> (32 - shiftCount));
        }

        public static ulong RotateLeft(this ulong operand, int shiftCount)
        {
            shiftCount &= 0x3f;
            return (operand << shiftCount) | (operand >> (64 - shiftCount));
        }
    }
}
