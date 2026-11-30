using System.Globalization;
using System.Text.Json;

namespace PushRelay.Client.Core;

/// <summary>
/// Strict parser of the relay's typed result (README section 7, result.schema.json). Anything that is not
/// exactly one of the eight result shapes is "no valid result": invalid UTF-8, duplicate or unknown or
/// differently cased members, null, a wrong JSON type, a number written as 1.0 or 1e2, data after the
/// value, a reason outside the vocabulary.
/// </summary>
internal static class ResultParser
{
    private static readonly Dictionary<string, RejectReason> Reasons = new(StringComparer.Ordinal)
    {
        ["too_large"] = RejectReason.TooLarge,
        ["malformed"] = RejectReason.Malformed,
        ["duplicate_key"] = RejectReason.DuplicateKey,
        ["unknown_field"] = RejectReason.UnknownField,
        ["bad_public_key"] = RejectReason.BadPublicKey,
        ["bad_signature"] = RejectReason.BadSignature,
        ["unsupported_version"] = RejectReason.UnsupportedVersion,
        ["app_mismatch"] = RejectReason.AppMismatch,
        ["type_not_allowed"] = RejectReason.TypeNotAllowed,
        ["urgency_not_allowed"] = RejectReason.UrgencyNotAllowed,
        ["bad_id"] = RejectReason.BadId,
        ["bad_delivery"] = RejectReason.BadDelivery,
        ["bad_body"] = RejectReason.BadBody,
        ["bad_state"] = RejectReason.BadState,
        ["event_not_allowed"] = RejectReason.EventNotAllowed,
        ["bad_platform"] = RejectReason.BadPlatform,
        ["bad_environment"] = RejectReason.BadEnvironment,
        ["bad_token"] = RejectReason.BadToken,
        ["bad_server_id"] = RejectReason.BadServerId,
        ["bad_ticket"] = RejectReason.BadTicket,
        ["bad_challenge"] = RejectReason.BadChallenge,
        ["challenge_expired"] = RejectReason.ChallengeExpired,
        ["bad_attestation"] = RejectReason.BadAttestation,
        ["bad_assertion"] = RejectReason.BadAssertion,
    };

    public static bool TryParse(ReadOnlySpan<byte> json, out PushOutcome outcome)
    {
        outcome = null!;
        Dictionary<string, object>? members = ReadFlatObject(json);
        if (members is null || !members.TryGetValue("result", out object? tag) || tag is not string result)
        {
            return false;
        }

        switch (result)
        {
            case "accepted" when members.Count == 1:
                outcome = new PushOutcome.Accepted();
                return true;
            case "token_invalid" when members.Count == 1:
                outcome = new PushOutcome.TokenInvalid();
                return true;
            case "ticket_expired" when members.Count == 1:
                outcome = new PushOutcome.TicketExpired();
                return true;
            case "ticket_invalid" when members.Count == 1:
                outcome = new PushOutcome.TicketInvalid();
                return true;
            case "rejected" when members.Count == 2
                && members.TryGetValue("reason", out object? reason)
                && reason is string reasonText
                && Reasons.TryGetValue(reasonText, out RejectReason parsedReason):
                outcome = new PushOutcome.Rejected(parsedReason);
                return true;
            case "clock_skew" when members.Count == 2
                && members.TryGetValue("relay_time", out object? relayTime)
                && relayTime is long time:
                outcome = new PushOutcome.ClockSkew(time);
                return true;
            case "rate_limited" when members.Count == 2
                && members.TryGetValue("retry_after", out object? retryAfter)
                && retryAfter is long seconds
                && seconds >= 0:
                outcome = new PushOutcome.RateLimited(seconds);
                return true;
            case "unavailable" when members.Count == 2
                && members.TryGetValue("handed_off", out object? handedOff)
                && handedOff is bool flag:
                outcome = new PushOutcome.Unavailable(flag);
                return true;
            default:
                return false;
        }
    }

    internal static string WireName(RejectReason reason)
    {
        return Reasons.First(kv => kv.Value == reason).Key;
    }

    /// <summary>A flat JSON object whose values are strings, integers or booleans; null when anything else.</summary>
    private static Dictionary<string, object>? ReadFlatObject(ReadOnlySpan<byte> json)
    {
        var options = new JsonReaderOptions { CommentHandling = JsonCommentHandling.Disallow, AllowTrailingCommas = false, MaxDepth = 16 };
        var members = new Dictionary<string, object>(StringComparer.Ordinal);
        if (!System.Text.Unicode.Utf8.IsValid(json))
        {
            return null;
        }

        try
        {
            var reader = new Utf8JsonReader(json, isFinalBlock: true, new JsonReaderState(options));
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                string name = reader.GetString()!;
                if (!reader.Read())
                {
                    return null;
                }

                object value;
                switch (reader.TokenType)
                {
                    case JsonTokenType.String:
                        value = reader.GetString()!;
                        break;
                    case JsonTokenType.True:
                        value = true;
                        break;
                    case JsonTokenType.False:
                        value = false;
                        break;
                    case JsonTokenType.Number:
                        if (!TryPlainInteger(reader.ValueSpan, out long number))
                        {
                            return null;
                        }

                        value = number;
                        break;
                    default:
                        return null;
                }

                if (!members.TryAdd(name, value))
                {
                    return null;
                }
            }

            if (reader.TokenType != JsonTokenType.EndObject)
            {
                return null;
            }

            // Data after the first value is an error: the reader throws on it; this also covers a clean end.
            return reader.Read() ? null : members;
        }
        catch (JsonException)
        {
            return null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static bool TryPlainInteger(ReadOnlySpan<byte> raw, out long value)
    {
        value = 0;
        if (raw.IndexOfAny((byte)'.', (byte)'e', (byte)'E') >= 0 || raw.SequenceEqual("-0"u8) || !JsonScanner.IsAcceptableNumber(raw))
        {
            return false;
        }

        return long.TryParse(System.Text.Encoding.ASCII.GetString(raw), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);
    }
}
