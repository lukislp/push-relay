using System.Buffers;
using System.Text.Json;

namespace PushRelay.Client.Core;

internal enum ScanStatus
{
    Ok,
    Malformed,
    DuplicateKey,
    NullValue,
    BadNumber,
    NotAnObject,
}

/// <summary>
/// Reads one JSON document under the strict rules of README section 1 (valid UTF-8, one value, no
/// duplicate key at any depth after unescaping, no null, bounded depth, plain integers within +-2^53) and,
/// when asked, writes it back compactly. The compact form is a copy of the original tokens: names, strings
/// and numbers keep their exact spelling and the member order is the caller's. Nothing is re-interpreted,
/// so a number such as 1.50 stays 1.50.
/// </summary>
internal static class JsonScanner
{
    public static ScanStatus Scan(
        ReadOnlySpan<byte> json,
        int maxDepth,
        bool allowNull,
        IBufferWriter<byte>? compactOutput = null)
    {
        // Invalid UTF-8 is never "repaired" (README section 1, rule 1); the reader alone would not notice it
        // inside a string it does not decode.
        if (!System.Text.Unicode.Utf8.IsValid(json))
        {
            return ScanStatus.Malformed;
        }

        var options = new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false,
            MaxDepth = maxDepth,
        };

        try
        {
            return ScanCore(json, options, allowNull, compactOutput);
        }
        catch (JsonException)
        {
            return ScanStatus.Malformed;
        }
        catch (InvalidOperationException)
        {
            return ScanStatus.Malformed;
        }
    }

    private static ScanStatus ScanCore(
        ReadOnlySpan<byte> json,
        JsonReaderOptions options,
        bool allowNull,
        IBufferWriter<byte>? output)
    {
        var reader = new Utf8JsonReader(json, isFinalBlock: true, new JsonReaderState(options));
        var keys = new Stack<HashSet<string>?>();
        var needComma = new Stack<bool>();
        bool first = true;
        bool afterName = false;

        while (reader.Read())
        {
            JsonTokenType token = reader.TokenType;
            if (first)
            {
                if (token != JsonTokenType.StartObject)
                {
                    return ScanStatus.NotAnObject;
                }

                first = false;
            }

            bool isValue = token is JsonTokenType.StartObject or JsonTokenType.StartArray or JsonTokenType.String
                or JsonTokenType.Number or JsonTokenType.True or JsonTokenType.False or JsonTokenType.Null;

            if (isValue && !afterName && needComma.Count > 0 && needComma.Peek())
            {
                Put(output, ","u8);
            }

            switch (token)
            {
                case JsonTokenType.StartObject:
                    Put(output, "{"u8);
                    keys.Push([]);
                    needComma.Push(false);
                    break;
                case JsonTokenType.StartArray:
                    Put(output, "["u8);
                    keys.Push(null);
                    needComma.Push(false);
                    break;
                case JsonTokenType.EndObject:
                case JsonTokenType.EndArray:
                    Put(output, token == JsonTokenType.EndObject ? "}"u8 : "]"u8);
                    keys.Pop();
                    needComma.Pop();
                    if (needComma.Count > 0)
                    {
                        needComma.Pop();
                        needComma.Push(true);
                    }

                    continue;
                case JsonTokenType.PropertyName:
                    if (!keys.Peek()!.Add(reader.GetString()!))
                    {
                        return ScanStatus.DuplicateKey;
                    }

                    if (needComma.Peek())
                    {
                        Put(output, ","u8);
                    }

                    Put(output, "\""u8);
                    Put(output, reader.ValueSpan);
                    Put(output, "\":"u8);
                    afterName = true;
                    continue;
                case JsonTokenType.String:
                    Put(output, "\""u8);
                    Put(output, reader.ValueSpan);
                    Put(output, "\""u8);
                    break;
                case JsonTokenType.Number:
                    if (!IsAcceptableNumber(reader.ValueSpan))
                    {
                        return ScanStatus.BadNumber;
                    }

                    Put(output, reader.ValueSpan);
                    break;
                case JsonTokenType.True:
                    Put(output, "true"u8);
                    break;
                case JsonTokenType.False:
                    Put(output, "false"u8);
                    break;
                case JsonTokenType.Null:
                    if (!allowNull)
                    {
                        return ScanStatus.NullValue;
                    }

                    Put(output, "null"u8);
                    break;
                default:
                    return ScanStatus.Malformed;
            }

            // A complete value (scalar) or the opening of a container has been written.
            if (token is not (JsonTokenType.StartObject or JsonTokenType.StartArray))
            {
                needComma.Pop();
                needComma.Push(true);
            }

            afterName = false;
        }

        return first ? ScanStatus.Malformed : ScanStatus.Ok;
    }

    /// <summary>
    /// An integer (no fraction, no exponent) must not be "-0" and must lie within +-2^53. A number with a
    /// fraction or exponent is left to the relay's field specification, which knows the field's kind.
    /// </summary>
    internal static bool IsAcceptableNumber(ReadOnlySpan<byte> raw)
    {
        if (raw.IndexOfAny((byte)'.', (byte)'e', (byte)'E') >= 0)
        {
            return true;
        }

        if (raw.SequenceEqual("-0"u8))
        {
            return false;
        }

        ReadOnlySpan<byte> digits = raw.Length > 0 && raw[0] == (byte)'-' ? raw[1..] : raw;
        if (digits.Length > 16)
        {
            return false;
        }

        long value = 0;
        foreach (byte d in digits)
        {
            value = (value * 10) + (d - (byte)'0');
        }

        return value <= Limits.MaxSafeInteger;
    }

    private static void Put(IBufferWriter<byte>? output, ReadOnlySpan<byte> bytes)
    {
        if (output is null)
        {
            return;
        }

        bytes.CopyTo(output.GetSpan(bytes.Length));
        output.Advance(bytes.Length);
    }
}
