using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PushRelay.Client.Core;

namespace PushRelay.Client.Tests;

/// <summary>Every test here reads the contract's vectors in place (contract/relay.v1/vectors).</summary>
public class ContractVectorTests
{
    [Fact]
    public void ServerIdIsDerivedFromThePublicKeyForBothTestServers()
    {
        using JsonDocument keys = Vectors.Load("keys.json");
        foreach (string name in new[] { "server_a", "server_b" })
        {
            JsonElement server = keys.RootElement.GetProperty(name);
            using ServerIdentity identity = ServerIdentity.FromPrivateKey(Vectors.Hex(server.GetProperty("seed_hex").GetString()!));
            Assert.Equal(server.GetProperty("public_b64").GetString(), identity.PublicKeyBase64Url);
            Assert.Equal(server.GetProperty("server_id").GetString(), identity.ServerId);
            Assert.Equal(Base64Url.Encode(SHA256.HashData(identity.PublicKey.Span)), identity.ServerId);
        }
    }

    [Fact]
    public void SignatureVectorsValidCaseReproducesTheSignatureByteForByte()
    {
        using JsonDocument doc = Vectors.Load("signature.json");
        using ServerIdentity identity = TestData.IdentityA();
        int checkedCases = 0;
        foreach (JsonElement c in doc.RootElement.GetProperty("cases").EnumerateArray().Where(c => c.GetProperty("valid").GetBoolean()))
        {
            byte[] body = Vectors.BodyBytes(c);
            byte[] signature = identity.Sign(EnvelopeSerializer.SignatureInput(c.GetProperty("host").GetString()!, body));
            Assert.Equal(c.GetProperty("signature").GetString(), Base64Url.Encode(signature));
            checkedCases++;
        }

        Assert.True(checkedCases >= 1);
    }

    [Fact]
    public void SignatureVectorsEveryCaseIsJudgedLikeTheContractSaysByTheTestVerifier()
    {
        using JsonDocument doc = Vectors.Load("signature.json");
        foreach (JsonElement c in doc.RootElement.GetProperty("cases").EnumerateArray())
        {
            string name = c.GetProperty("name").GetString()!;
            (bool valid, string? reason, string? serverId) = TestVerifier.Verify(
                c.GetProperty("host").GetString()!,
                Vectors.BodyBytes(c),
                c.GetProperty("signature").GetString()!);

            Assert.True(c.GetProperty("valid").GetBoolean() == valid, $"case {name}: valid");
            if (valid)
            {
                Assert.Equal(c.GetProperty("server_id").GetString(), serverId);
            }
            else
            {
                Assert.True(c.GetProperty("result").GetProperty("reason").GetString() == reason, $"case {name}: reason {reason}");
            }
        }
    }

    [Fact]
    public void SignatureVectorsMalleatedScalarIsRejected()
    {
        using JsonDocument doc = Vectors.Load("signature.json");
        JsonElement c = doc.RootElement.GetProperty("cases").EnumerateArray().Single(x => x.GetProperty("name").GetString() == "malleated_s");
        Assert.False(TestVerifier.Verify(c.GetProperty("host").GetString()!, Vectors.BodyBytes(c), c.GetProperty("signature").GetString()!).Valid);
    }

    [Fact]
    public void ContentVectorsEncryptionReproducesTheExactEnvelopeMemberWithTheFixedNonce()
    {
        using JsonDocument doc = Vectors.Load("content.json");
        foreach (JsonElement c in doc.RootElement.GetProperty("encrypt").EnumerateArray())
        {
            string name = c.GetProperty("name").GetString()!;
            using ContentKey key = ContentKey.Create(c.GetProperty("kid").GetString()!, Vectors.Hex(c.GetProperty("key_hex").GetString()!));
            string app = c.GetProperty("app_id").GetString()!;
            byte[] nonce = Vectors.Hex(c.GetProperty("nonce_hex").GetString()!);
            byte[] plaintext = Encoding.UTF8.GetBytes(c.GetProperty("plaintext_json").GetString()!);

            Assert.Equal(c.GetProperty("aad_hex").GetString(), Convert.ToHexString(AlertContentCipher.Aad(app, PushType.Alert, key.KeyId)).ToLowerInvariant());
            Assert.Equal(c.GetProperty("e").GetString(), AlertContentCipher.EncryptWithNonce(key, app, PushType.Alert, plaintext, nonce));

            // The public path: the library builds the plaintext itself and takes the nonce from the source.
            using JsonDocument plain = JsonDocument.Parse(plaintext);
            JsonElement envelopeId = plain.RootElement.GetProperty("id");
            bool hasDest = plain.RootElement.TryGetProperty("dest", out JsonElement destElement);
            if (!plain.RootElement.TryGetProperty("title", out JsonElement title)
                || !plain.RootElement.TryGetProperty("body", out _)
                || plain.RootElement.EnumerateObject().Count() != (hasDest ? 4 : 3)
                || (hasDest && !(destElement.ValueKind == JsonValueKind.String && Syntax.IsDestination(destElement.GetString()))))
            {
                // The library writes title, body, id and a valid dest when there is one, and nothing else;
                // the vectors with one of the two texts, with an unknown member or with an invalid dest
                // (a writer never writes one) are covered by the fixed-nonce check above.
                Assert.True(
                    name is "maximum" or "title_only" or "body_only" or "unknown_member_ignored"
                        or "dest_wrong_format_ignored" or "dest_too_long_ignored" or "dest_not_a_string_ignored",
                    $"case {name}");
                continue;
            }

            var content = new AlertContent(title.GetString()!, plain.RootElement.GetProperty("body").GetString()!, hasDest ? destElement.GetString() : null);
            Assert.Equal(plaintext, AlertContentCipher.BuildPlaintext(content, envelopeId.GetString()!));
            var random = new ScriptedRandom(nonce);
            Assert.True(c.GetProperty("e").GetString() == AlertContentCipher.Encrypt(key, app, envelopeId.GetString()!, content, random), $"case {name}");
            Assert.Equal(1, random.Calls);
        }
    }

    [Fact]
    public void ContentVectorsDecryptionReturnsTheOriginalContent()
    {
        using JsonDocument doc = Vectors.Load("content.json");
        foreach (JsonElement c in doc.RootElement.GetProperty("encrypt").EnumerateArray())
        {
            using ContentKey key = ContentKey.Create(c.GetProperty("kid").GetString()!, Vectors.Hex(c.GetProperty("key_hex").GetString()!));
            using JsonDocument plain = JsonDocument.Parse(c.GetProperty("plaintext_json").GetString()!);
            DecryptedAlert? alert = AlertContentCipher.TryDecrypt(key, c.GetProperty("app_id").GetString()!, PushType.Alert, c.GetProperty("e").GetString()!);
            Assert.NotNull(alert);
            Assert.Equal(plain.RootElement.TryGetProperty("title", out JsonElement t) ? t.GetString() : null, alert.Title);
            Assert.Equal(plain.RootElement.TryGetProperty("body", out JsonElement b) ? b.GetString() : null, alert.Body);
            Assert.Equal(plain.RootElement.GetProperty("id").GetString(), alert.Id);

            // dest: the name when it is a string of the right format, otherwise null; never a refusal.
            string? expectedDest = plain.RootElement.TryGetProperty("dest", out JsonElement d)
                && d.ValueKind == JsonValueKind.String
                && Syntax.IsDestination(d.GetString())
                    ? d.GetString()
                    : null;
            Assert.Equal(expectedDest, alert.Destination);
        }
    }

    [Fact]
    public void ContentVectorsTheDestCasesCoverAValidAnAbsentAndEveryInvalidDest()
    {
        using JsonDocument doc = Vectors.Load("content.json");
        var valid = new List<string>();
        var invalid = new List<string>();
        foreach (JsonElement c in doc.RootElement.GetProperty("encrypt").EnumerateArray())
        {
            using JsonDocument plain = JsonDocument.Parse(c.GetProperty("plaintext_json").GetString()!);
            if (!plain.RootElement.TryGetProperty("dest", out JsonElement d))
            {
                continue;
            }

            (d.ValueKind == JsonValueKind.String && Syntax.IsDestination(d.GetString()) ? valid : invalid).Add(c.GetProperty("name").GetString()!);
        }

        Assert.Equal(["with_dest", "dest_longest"], valid);
        Assert.Equal(["dest_wrong_format_ignored", "dest_too_long_ignored", "dest_not_a_string_ignored"], invalid);
    }

    [Fact]
    public void ContentVectorsEveryReaderRejectCaseAuthenticatesButIsRefused()
    {
        using JsonDocument doc = Vectors.Load("content.json");
        int cases = 0;
        foreach (JsonElement c in doc.RootElement.GetProperty("reader_reject").EnumerateArray())
        {
            string name = c.GetProperty("name").GetString()!;
            using ContentKey key = ContentKey.Create(c.GetProperty("kid").GetString()!, Vectors.Hex(c.GetProperty("key_hex").GetString()!));
            string app = c.GetProperty("app_id").GetString()!;
            byte[] plaintext = Encoding.UTF8.GetBytes(c.GetProperty("plaintext_json").GetString()!);

            // The ciphertext is genuine: it is exactly what the fixed nonce gives, so the refusal
            // comes from the layout of the plaintext and not from a failed authentication.
            Assert.True(c.GetProperty("e").GetString() == AlertContentCipher.EncryptWithNonce(key, app, PushType.Alert, plaintext, Vectors.Hex(c.GetProperty("nonce_hex").GetString()!)), $"case {name}");
            Assert.True(AlertContentCipher.TryDecrypt(key, app, PushType.Alert, c.GetProperty("e").GetString()!) is null, $"case {name}");
            cases++;
        }

        Assert.True(cases > 0);
    }

    [Fact]
    public void ContentVectorsEveryMustFailCaseFailsToDecrypt()
    {
        using JsonDocument doc = Vectors.Load("content.json");
        foreach (JsonElement c in doc.RootElement.GetProperty("decrypt_fail").EnumerateArray())
        {
            using ContentKey key = ContentKey.Create(c.GetProperty("kid").GetString()!, Vectors.Hex(c.GetProperty("key_hex").GetString()!));
            PushType type = c.GetProperty("type").GetString() == "alert" ? PushType.Alert : PushType.Background;
            Assert.Null(AlertContentCipher.TryDecrypt(key, c.GetProperty("app_id").GetString()!, type, c.GetProperty("e").GetString()!));
        }
    }

    [Fact]
    public void ContentVectorsThePlaintextOverTheLimitIsRefusedBeforeAnyNonceIsDrawn()
    {
        using JsonDocument doc = Vectors.Load("content.json");
        string refused = doc.RootElement.GetProperty("refuse_plaintext_json").GetString()!;
        Assert.Equal(doc.RootElement.GetProperty("refuse_plaintext_bytes").GetInt32(), Encoding.UTF8.GetByteCount(refused));

        using JsonDocument plain = JsonDocument.Parse(refused);
        var random = new ScriptedRandom();
        using ContentKey key = TestData.Key();
        var content = new AlertContent(plain.RootElement.TryGetProperty("title", out JsonElement t) ? t.GetString()! : string.Empty, plain.RootElement.GetProperty("body").GetString()!);

        Assert.Throws<ArgumentException>(() => AlertContentCipher.Encrypt(key, TestData.AppId, "NSjm9jdBGmHpPHmC2NbhCg", content, random));
        Assert.Equal(0, random.Calls);
        Assert.Throws<ArgumentException>(() => AlertContentCipher.EncryptWithNonce(key, TestData.AppId, PushType.Alert, Encoding.UTF8.GetBytes(refused), new byte[12]));
    }

    [Fact]
    public void EnvelopeVectorsEveryValidEnvelopeIsReproducedByTheBuildersByteForByte()
    {
        using JsonDocument doc = Vectors.Load("envelope.json");
        int reproduced = 0;
        foreach (JsonElement c in doc.RootElement.GetProperty("cases").EnumerateArray().Where(c => c.GetProperty("expect").GetProperty("valid").GetBoolean()))
        {
            string name = c.GetProperty("name").GetString()!;
            byte[] expectedBody = Vectors.BodyBytes(c);
            using JsonDocument envelope = JsonDocument.Parse(expectedBody);

            PushRequest request = EnvelopeInputs.Build(envelope.RootElement);
            var transport = new FakeTransport(c.GetProperty("host").GetString()!);
            RelayClient client = TestData.Client(transport);
            SignedEnvelope signed = client.Sign(request, envelope.RootElement.GetProperty("ts").GetInt64());

            Assert.True(expectedBody.AsSpan().SequenceEqual(signed.Body.Span), $"case {name}: body bytes differ");
            Assert.True(c.GetProperty("signature").GetString() == signed.Signature, $"case {name}: signature differs");
            Assert.True(signed.Body.Length <= 8192);
            reproduced++;
        }

        Assert.Equal(12, reproduced);
    }

    [Fact]
    public void EnvelopeVectorsEveryFlawTheLibraryCanSeeLocallyIsRefusedBeforeSending()
    {
        string[] refusedLocally =
        [
            "ttl_too_large", "ttl_negative", "id_wrong_length", "id_not_base64url", "collapse_too_long",
            "alert_e_not_padded", "alert_kid_with_dot", "alert_group_too_long", "la_token_odd_length",
            "la_start_without_attributes", "la_update_with_attributes", "ticket_malformed",
        ];

        using JsonDocument doc = Vectors.Load("envelope.json");
        foreach (string name in refusedLocally)
        {
            JsonElement c = doc.RootElement.GetProperty("cases").EnumerateArray().Single(x => x.GetProperty("name").GetString() == name);
            using JsonDocument envelope = JsonDocument.Parse(Vectors.BodyBytes(c));
            Assert.True(
                Throws(() => EnvelopeInputs.Build(envelope.RootElement)),
                $"case {name} should be refused by the builders");
        }
    }

    [Fact]
    public void EnvelopeVectorsTheOversizeEnvelopeIsRefusedLocally()
    {
        using JsonDocument doc = Vectors.Load("envelope.json");
        JsonElement c = doc.RootElement.GetProperty("cases").EnumerateArray().Single(x => x.GetProperty("name").GetString() == "too_large");
        Assert.True(Vectors.BodyBytes(c).Length > 8192);

        // A state that pushes the envelope over 8192 bytes is an argument error, not a send.
        TestData.Client(new FakeTransport()).Sign(PushRequest.ForBackground(TestData.Ticket, TestData.Normal, "NSjm9jdBGmHpPHmC2NbhCg"));
        PushRequest big = PushRequest.ForLiveActivity(
            TestData.Ticket,
            LiveActivityPush.Update(new string('a', 64), "{\"label\":\"" + new string('x', 8200) + "\"}"),
            TestData.Normal,
            "NSjm9jdBGmHpPHmC2NbhCg");
        Assert.Throws<ArgumentException>(() => TestData.Client(new FakeTransport()).Sign(big));
    }

    [Fact]
    public void ResultVectorsEveryResultObjectInTheEnvelopeVectorsParsesToItsCase()
    {
        using JsonDocument doc = Vectors.Load("envelope.json");
        var seen = new HashSet<string>();
        foreach (JsonElement c in doc.RootElement.GetProperty("cases").EnumerateArray().Where(c => !c.GetProperty("expect").GetProperty("valid").GetBoolean()))
        {
            JsonElement result = c.GetProperty("expect").GetProperty("result");
            Assert.True(ResultParser.TryParse(Encoding.UTF8.GetBytes(result.GetRawText()), out PushOutcome outcome), c.GetProperty("name").GetString());
            seen.Add(outcome.GetType().Name);
            if (outcome is PushOutcome.Rejected r)
            {
                Assert.Equal(result.GetProperty("reason").GetString(), ResultParser.WireName(r.Reason));
            }
        }

        Assert.Contains("Rejected", seen);
        Assert.Contains("ClockSkew", seen);
        Assert.Contains("TicketExpired", seen);
        Assert.Contains("TicketInvalid", seen);
    }

    private static bool Throws(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException or KeyNotFoundException)
        {
            return true;
        }
    }
}

/// <summary>Turns a vector envelope into the inputs of the library's builders.</summary>
internal static class EnvelopeInputs
{
    public static PushRequest Build(JsonElement envelope)
    {
        Ticket ticket = Ticket.Parse(envelope.GetProperty("ticket").GetString()!);
        JsonElement d = envelope.GetProperty("delivery");
        var delivery = new Delivery(
            d.GetProperty("urgency").GetString() switch
            {
                "normal" => Urgency.Normal,
                "time_sensitive" => Urgency.TimeSensitive,
                "critical" => Urgency.Critical,
                _ => throw new ArgumentException("urgency"),
            },
            d.GetProperty("ttl").GetInt32(),
            d.TryGetProperty("collapse", out JsonElement collapse) ? collapse.GetString() : null);
        string id = envelope.GetProperty("id").GetString()!;
        JsonElement body = envelope.GetProperty("body");

        switch (envelope.GetProperty("type").GetString())
        {
            case "alert":
                return PushRequest.ForAlert(
                    ticket,
                    body.GetProperty("kid").GetString()!,
                    body.GetProperty("e").GetString()!,
                    body.TryGetProperty("group", out JsonElement group) ? group.GetString() : null,
                    delivery,
                    id);
            case "background":
                return PushRequest.ForBackground(ticket, delivery, id);
            default:
                string token = body.GetProperty("token").GetString()!;
                string state = body.GetProperty("state").GetRawText();
                string kind = body.GetProperty("event").GetString()!;
                if (kind != "start" && body.TryGetProperty("attributes", out _))
                {
                    // The typed API cannot even express attributes on a non-start event.
                    throw new ArgumentException("attributes on a non-start event");
                }

                long? stale = body.TryGetProperty("stale_at", out JsonElement s) ? s.GetInt64() : null;
                long? dismiss = body.TryGetProperty("dismiss_at", out JsonElement di) ? di.GetInt64() : null;
                LiveActivityAlert? alert = body.TryGetProperty("alert", out JsonElement a)
                    ? new LiveActivityAlert(a.GetProperty("key").GetString()!, a.GetProperty("args").EnumerateArray().Select(x => x.GetDouble()).ToArray())
                    : null;
                LiveActivityPush push = kind switch
                {
                    "update" => LiveActivityPush.Update(token, state, stale, dismiss, alert),
                    "end" => LiveActivityPush.End(token, state, stale, dismiss, alert),
                    _ => LiveActivityPush.Start(token, state, body.GetProperty("attributes").GetRawText(), stale, dismiss, alert),
                };
                return PushRequest.ForLiveActivity(ticket, push, delivery, id);
        }
    }
}
