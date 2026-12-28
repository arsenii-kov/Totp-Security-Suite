using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Media.Imaging;
using QRCoder;

namespace TotpAuthenticatorApp
{
    public static class Base32
    {
        private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

        public static byte[] ToBytes(string input)
        {
            if (string.IsNullOrWhiteSpace(input)) return Array.Empty<byte>();

            input = input.TrimEnd('=').ToUpperInvariant().Replace(" ", "");
            var bytes = new List<byte>();
            int bitBuffer = 0, bitCount = 0;

            foreach (char c in input)
            {
                int val = Alphabet.IndexOf(c);
                if (val == -1) continue;

                bitBuffer = (bitBuffer << 5) | val;
                bitCount += 5;

                if (bitCount >= 8)
                {
                    bitCount -= 8;
                    bytes.Add((byte)(bitBuffer >> bitCount));
                }
            }
            return bytes.ToArray();
        }

        public static string FromBytes(byte[] data)
        {
            if (data == null || data.Length == 0) return string.Empty;

            var result = new StringBuilder();
            int bitBuffer = 0, bitCount = 0;

            foreach (byte b in data)
            {
                bitBuffer = (bitBuffer << 8) | b;
                bitCount += 8;

                while (bitCount >= 5)
                {
                    bitCount -= 5;
                    result.Append(Alphabet[(bitBuffer >> bitCount) & 0x1F]);
                }
            }

            if (bitCount > 0)
            {
                result.Append(Alphabet[(bitBuffer << (5 - bitCount)) & 0x1F]);
            }

            return result.ToString();
        }
    }

    public sealed class TotpTrace
    {
        public long UnixSeconds { get; init; }
        public long TimeStep { get; init; }
        public int RemainingSeconds { get; init; }
        public string HmacHex { get; init; } = string.Empty;
        public int Offset { get; init; }
        public string TruncatedHex { get; init; } = string.Empty;
        public int BinaryCode { get; init; }
        public string Code { get; init; } = "000000";
    }

    public readonly record struct TotpValidationResult(bool IsValid, int MatchedStepOffset);

    public static class TotpEngine
    {
        public const int DefaultInterval = 30;
        public const int Digits = 6;

        public static string GenerateSecret(int byteLength = 20)
        {
            byte[] bytes = RandomNumberGenerator.GetBytes(byteLength);
            return Base32.FromBytes(bytes);
        }

        public static string ComputeTotp(string base32Secret, long timeStep, int digits = Digits)
        {
            byte[] key = Base32.ToBytes(base32Secret);
            if (key.Length == 0) return new string('0', digits);

            byte[] counterBytes = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(timeStep));

            using var hmac = new HMACSHA1(key);
            byte[] hash = hmac.ComputeHash(counterBytes);

            int offset = hash[^1] & 0x0F;
            int binaryCode = ((hash[offset] & 0x7F) << 24)
                           | ((hash[offset + 1] & 0xFF) << 16)
                           | ((hash[offset + 2] & 0xFF) << 8)
                           | (hash[offset + 3] & 0xFF);

            int otp = binaryCode % (int)Math.Pow(10, digits);
            return otp.ToString().PadLeft(digits, '0');
        }

        public static TotpTrace ComputeTotpWithTrace(string base32Secret, int interval = DefaultInterval, int digits = Digits)
        {
            long unixSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            long timeStep = unixSeconds / interval;
            int remaining = interval - (int)(unixSeconds % interval);

            byte[] key = Base32.ToBytes(base32Secret);
            if (key.Length == 0)
            {
                return new TotpTrace
                {
                    UnixSeconds = unixSeconds,
                    TimeStep = timeStep,
                    RemainingSeconds = remaining,
                    Code = new string('0', digits)
                };
            }

            byte[] counterBytes = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(timeStep));
            using var hmac = new HMACSHA1(key);
            byte[] hash = hmac.ComputeHash(counterBytes);

            int offset = hash[^1] & 0x0F;
            int binaryCode = ((hash[offset] & 0x7F) << 24)
                           | ((hash[offset + 1] & 0xFF) << 16)
                           | ((hash[offset + 2] & 0xFF) << 8)
                           | (hash[offset + 3] & 0xFF);

            int otp = binaryCode % (int)Math.Pow(10, digits);
            string code = otp.ToString().PadLeft(digits, '0');

            return new TotpTrace
            {
                UnixSeconds = unixSeconds,
                TimeStep = timeStep,
                RemainingSeconds = remaining,
                HmacHex = BitConverter.ToString(hash).Replace("-", " "),
                Offset = offset,
                TruncatedHex = BitConverter.ToString(hash, offset, 4).Replace("-", " "),
                BinaryCode = binaryCode,
                Code = code
            };
        }

        public static (string code, int remainingSeconds) GetCurrentCode(string base32Secret, int interval = DefaultInterval)
        {
            long unixSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            long timeStep = unixSeconds / interval;
            int remaining = interval - (int)(unixSeconds % interval);

            return (ComputeTotp(base32Secret, timeStep), remaining);
        }

        public static TotpValidationResult ValidateCodeDetailed(string base32Secret, string inputCode, int window = 1, int interval = DefaultInterval)
        {
            if (string.IsNullOrWhiteSpace(inputCode)) return new TotpValidationResult(false, 0);
            inputCode = inputCode.Trim().Replace(" ", "");
            if (inputCode.Length != Digits) return new TotpValidationResult(false, 0);

            byte[] inputBytes = Encoding.ASCII.GetBytes(inputCode);
            long unixSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            long currentStep = unixSeconds / interval;

            // Check current step first, then adjacent steps within drift window
            int[] offsets = window == 1 ? new[] { 0, -1, 1 } : BuildOffsets(window);
            foreach (int i in offsets)
            {
                string expected = ComputeTotp(base32Secret, currentStep + i);
                byte[] expectedBytes = Encoding.ASCII.GetBytes(expected);
                if (CryptographicOperations.FixedTimeEquals(expectedBytes, inputBytes))
                {
                    return new TotpValidationResult(true, i);
                }
            }

            return new TotpValidationResult(false, 0);
        }

        public static bool ValidateCode(string base32Secret, string inputCode, int window = 1, int interval = DefaultInterval)
        {
            return ValidateCodeDetailed(base32Secret, inputCode, window, interval).IsValid;
        }

        private static int[] BuildOffsets(int window)
        {
            var list = new List<int> { 0 };
            for (int i = 1; i <= window; i++)
            {
                list.Add(-i);
                list.Add(i);
            }
            return list.ToArray();
        }

        public static string BuildOtpAuthUri(string issuer, string account, string base32Secret)
        {
            return $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}?secret={base32Secret}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits=6&period=30";
        }

        public static BitmapImage GenerateQrCodeImage(string issuer, string account, string base32Secret)
        {
            string uri = BuildOtpAuthUri(issuer, account, base32Secret);

            using var qrGenerator = new QRCodeGenerator();
            using QRCodeData qrCodeData = qrGenerator.CreateQrCode(uri, QRCodeGenerator.ECCLevel.M);
            using var qrCode = new PngByteQRCode(qrCodeData);
            byte[] qrCodeBytes = qrCode.GetGraphic(10);

            var bitmap = new BitmapImage();
            using (var stream = new MemoryStream(qrCodeBytes))
            {
                bitmap.BeginInit();
                bitmap.CacheOption = BitmapCacheOption.OnLoad;
                bitmap.StreamSource = stream;
                bitmap.EndInit();
            }
            bitmap.Freeze();
            return bitmap;
        }
    }
}
