using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
namespace Paytm.Checksum
{
    public class Checksum
    {
        public static string GenerateSignature(Dictionary<string, string> input, string key) => Checksum.GenerateSignature(Checksum.GetStringByParams(input), key);

        public static string GenerateSignature(string input, string key)
        {
            try
            {
                Checksum.ValidateGenerateCheckSumInput(key);
                StringBuilder stringBuilder = new StringBuilder(input);
                stringBuilder.Append("|");
                string randomString = Checksum.GenerateRandomString(4);
                stringBuilder.Append(randomString);
                return Checksum.Encrypt(Checksum.GetHashedString(stringBuilder.ToString()) + randomString, key);
            }
            catch (Exception ex)
            {
                Checksum.ShowException(ex);
                return (string)null;
            }
        }

        public static bool VerifySignature(
          Dictionary<string, string> input,
          string key,
          string CheckSum)
        {
            return Checksum.VerifySignature(Checksum.GetStringByParams(input), key, CheckSum);
        }

        public static bool VerifySignature(string input, string key, string CheckSum)
        {
            try
            {
                Checksum.ValidateVerifyCheckSumInput(CheckSum, key);
                string str1 = Checksum.Decrypt(CheckSum, key);
                if (str1 == null || str1.Length < 4)
                    return false;
                string str2 = str1.Substring(str1.Length - 4, 4);
                StringBuilder stringBuilder = new StringBuilder();
                stringBuilder.Append(input);
                stringBuilder.Append("|");
                stringBuilder.Append(str2);
                return str1.Equals(Checksum.GetHashedString(stringBuilder.ToString()) + str2);
            }
            catch (Exception ex)
            {
                Checksum.ShowException(ex);
                return false;
            }
        }

        public static string Encrypt(string input, string key)
        {
            try
            {
                byte[] bytes = Encoding.ASCII.GetBytes(input);
                MemoryStream memoryStream = new MemoryStream();
                Rijndael rijndael = Rijndael.Create();
                rijndael.Key = Encoding.ASCII.GetBytes(key);
                rijndael.IV = new byte[16]
                {
          (byte) 64,
          (byte) 64,
          (byte) 64,
          (byte) 64,
          (byte) 38,
          (byte) 38,
          (byte) 38,
          (byte) 38,
          (byte) 35,
          (byte) 35,
          (byte) 35,
          (byte) 35,
          (byte) 36,
          (byte) 36,
          (byte) 36,
          (byte) 36
                };
                rijndael.Mode = CipherMode.CBC;
                rijndael.Padding = PaddingMode.PKCS7;
                CryptoStream cryptoStream = new CryptoStream((Stream)memoryStream, rijndael.CreateEncryptor(), CryptoStreamMode.Write);
                cryptoStream.Write(bytes, 0, bytes.Length);
                cryptoStream.Close();
                return Convert.ToBase64String(memoryStream.ToArray());
            }
            catch (Exception ex)
            {
                Checksum.ShowException(ex);
                return (string)null;
            }
        }

        public static string Decrypt(string input, string key)
        {
            try
            {
                byte[] buffer = Convert.FromBase64String(input);
                MemoryStream memoryStream = new MemoryStream();
                Rijndael rijndael = Rijndael.Create();
                rijndael.Key = Encoding.ASCII.GetBytes(key);
                rijndael.IV = new byte[16]
                {
          (byte) 64,
          (byte) 64,
          (byte) 64,
          (byte) 64,
          (byte) 38,
          (byte) 38,
          (byte) 38,
          (byte) 38,
          (byte) 35,
          (byte) 35,
          (byte) 35,
          (byte) 35,
          (byte) 36,
          (byte) 36,
          (byte) 36,
          (byte) 36
                };
                rijndael.Mode = CipherMode.CBC;
                rijndael.Padding = PaddingMode.PKCS7;
                CryptoStream cryptoStream = new CryptoStream((Stream)memoryStream, rijndael.CreateDecryptor(), CryptoStreamMode.Write);
                cryptoStream.Write(buffer, 0, buffer.Length);
                cryptoStream.Close();
                return Encoding.ASCII.GetString(memoryStream.ToArray());
            }
            catch (Exception ex)
            {
                Checksum.ShowException(ex);
                return (string)null;
            }
        }

        private static void ValidateGenerateCheckSumInput(string key)
        {
            if (key == null)
                throw new ArgumentNullException("Parameter cannot be null", "Specified key");
        }

        private static void ValidateVerifyCheckSumInput(string checkSum, string key)
        {
            if (key == null)
                throw new ArgumentNullException("Parameter cannot be null", "Specified key");
            if (checkSum == null)
                throw new ArgumentNullException("Parameter cannot be null", "Specified checkSum");
        }

        private static string GetStringByParams(Dictionary<string, string> parameters)
        {
            if (parameters == null)
                return "";
            SortedDictionary<string, string> sortedDictionary = new SortedDictionary<string, string>((IDictionary<string, string>)parameters, (IComparer<string>)StringComparer.Ordinal);
            StringBuilder stringBuilder = new StringBuilder("");
            foreach (KeyValuePair<string, string> keyValuePair in sortedDictionary)
            {
                string str = keyValuePair.Value ?? "";
                stringBuilder.Append(str).Append("|");
            }
            return stringBuilder.ToString().Substring(0, stringBuilder.Length - 1);
        }

        private static string GenerateRandomString(int length)
        {
            if (length <= 0)
                return "";
            Random random = new Random((int)DateTime.Now.Ticks);
            StringBuilder stringBuilder = new StringBuilder("");
            for (int index = 0; index < length; ++index)
            {
                int startIndex = random.Next("@#!abcdefghijklmonpqrstuvwxyz#@01234567890123456789#@ABCDEFGHIJKLMNOPQRSTUVWXYZ#@".Length);
                stringBuilder.Append("@#!abcdefghijklmonpqrstuvwxyz#@01234567890123456789#@ABCDEFGHIJKLMNOPQRSTUVWXYZ#@".Substring(startIndex, 1));
            }
            return stringBuilder.ToString();
        }

        private static string GetHashedString(string inputValue) => BitConverter.ToString(new SHA256Managed().ComputeHash(Encoding.ASCII.GetBytes(inputValue))).Replace("-", "").ToLower();

        private static void ShowException(Exception ex) => Console.WriteLine("Message : " + ex.Message + Environment.NewLine + "StackTrace : " + ex.StackTrace);
    }
}
