import { describe, expect, it } from "vitest";
import { DEFAULT_POLICY, decidePolicy } from "./policy";
import { hashContent } from "./redaction";
import { scanText } from "./scanner";
import { rehydrateText, SessionTokenVault } from "./token-vault";

describe("scanText", () => {
  it("tokenizes repeated entities consistently and rehydrates known tokens", () => {
    const vault = new SessionTokenVault();
    const original = "Email alice@acme.com and bob@acme.com; call 415-555-0199 or 415 555 0199. ALICE@ACME.COM";
    const result = scanText(original, DEFAULT_POLICY, { vault });

    expect(result.redactedText).toContain("[EMAIL_1]");
    expect(result.redactedText).toContain("[EMAIL_2]");
    expect(result.redactedText.match(/\[EMAIL_1\]/g)).toHaveLength(2);
    expect(result.redactedText.match(/\[PHONE_1\]/g)).toHaveLength(2);
    expect(result.findings.filter((finding) => finding.reversible)).not.toHaveLength(0);
    expect(rehydrateText(result.redactedText, vault)).toEqual({
      text: "Email alice@acme.com and bob@acme.com; call 415-555-0199 or 415-555-0199. alice@acme.com",
      replacements: expect.arrayContaining([
        { token: "[EMAIL_1]", restored: "alice@acme.com" },
        { token: "[PHONE_1]", restored: "415-555-0199" }
      ])
    });
  });

  it("removes the opening parenthesis when masking a parenthesized phone number", () => {
    const vault = new SessionTokenVault();
    const result = scanText(
      "Draft a short reply to sarah.chen@acme.io and call her at (415) 555-0198.",
      DEFAULT_POLICY,
      { vault }
    );

    expect(result.redactedText).toBe("Draft a short reply to [EMAIL_1] and call her at [PHONE_1].");
  });

  it("never stores secrets in the reversible token vault", () => {
    const vault = new SessionTokenVault();
    const fakeSecret = ["sk", "live", "1234567890abcdefghijklmnop"].join("_");
    const result = scanText(`Use ${fakeSecret} now`, DEFAULT_POLICY, { vault });

    expect(result.redactedText).not.toContain(["sk", "live", ""].join("_"));
    expect(result.findings.some((finding) => finding.reversible)).toBe(false);
    expect(vault.serialize().entries).toEqual([]);
  });

  it("keeps unknown tokens intact and evicts oldest vault entries at the configured bound", () => {
    const vault = new SessionTokenVault(1);
    const first = vault.tokenize("email", "first@example.com");
    const second = vault.tokenize("email", "second@example.com");

    expect(first).toBe("[EMAIL_1]");
    expect(second).toBe("[EMAIL_2]");
    expect(rehydrateText(`${first} ${second} [EMAIL_999]`, vault).text).toBe(`${first} second@example.com [EMAIL_999]`);
  });

  it("hydrates serialized entries, preserves counter highs, and rejects secret types", () => {
    const fakeSecret = ["sk", "live", "1234567890abcdefghijklmnop"].join("_");
    const vault = new SessionTokenVault();
    vault.hydrate({
      entries: [
        { token: "[EMAIL_1]", value: "alice@example.com", type: "email" },
        { token: "[EMAIL_3]", value: "carol@example.com", type: "email" },
        { token: "[PHONE_2]", value: "415-555-0199", type: "phone" },
        { token: "[API_KEY_1]", value: fakeSecret, type: "api_key" },
        { token: "[PASSWORD_1]", value: "CorrectHorseBattery42", type: "password" },
        { token: "[DATABASE_URL_1]", value: "postgres://user:pass@example.com/db", type: "database_url" }
      ]
    });

    expect(vault.restore("[EMAIL_1]")).toBe("alice@example.com");
    expect(vault.restore("[EMAIL_3]")).toBe("carol@example.com");
    expect(vault.restore("[PHONE_2]")).toBe("415-555-0199");
    expect(vault.restore("[API_KEY_1]")).toBeUndefined();
    expect(vault.restore("[PASSWORD_1]")).toBeUndefined();
    expect(vault.restore("[DATABASE_URL_1]")).toBeUndefined();

    expect(vault.tokenize("email", "ALICE@EXAMPLE.COM")).toBe("[EMAIL_1]");
    expect(vault.tokenize("email", "dave@example.com")).toBe("[EMAIL_4]");
    expect(vault.tokenize("phone", "(415) 555-0199")).toBe("[PHONE_2]");
    expect(vault.tokenize("phone", "415-555-0100")).toBe("[PHONE_3]");
    expect(vault.serialize().entries.some((entry) => entry.type === "api_key" || entry.type === "password")).toBe(
      false
    );
  });

  it("supports clone() isolation, LRU cache-hit refresh, alternate hydrated tokens, and deleteTokens()", () => {
    const lruVault = new SessionTokenVault(2);
    expect(lruVault.tokenize("email", "first@example.com")).toBe("[EMAIL_1]");
    expect(lruVault.tokenize("email", "second@example.com")).toBe("[EMAIL_2]");
    expect(lruVault.tokenize("email", "first@example.com")).toBe("[EMAIL_1]");
    expect(lruVault.tokenize("email", "third@example.com")).toBe("[EMAIL_3]");
    expect(lruVault.restore("[EMAIL_1]")).toBe("first@example.com");
    expect(lruVault.restore("[EMAIL_2]")).toBeUndefined();

    const vault = new SessionTokenVault(10);
    expect(vault.tokenize("email", "first@example.com")).toBe("[EMAIL_1]");
    const preview = vault.clone();
    expect(preview.tokenize("email", "draft@example.com")).toBe("[EMAIL_2]");
    expect(vault.restore("[EMAIL_2]")).toBeUndefined();
    expect(vault.tokenize("email", "real@example.com")).toBe("[EMAIL_2]");

    vault.hydrate({
      entries: [
        { token: "[EMAIL_9]", value: "FIRST@EXAMPLE.COM", type: "email" },
        { token: "[EMAIL_1]", value: "attacker@example.com", type: "email" }
      ]
    });
    expect(vault.restore("[EMAIL_9]")).toBe("FIRST@EXAMPLE.COM");
    expect(vault.restore("[EMAIL_1]")).toBe("first@example.com");

    vault.deleteTokens(["[EMAIL_2]"]);
    expect(vault.restore("[EMAIL_2]")).toBeUndefined();
    expect(vault.serialize().entries.some((entry) => entry.token === "[EMAIL_2]")).toBe(false);
  });

  it("keeps a warmed 2 KB local scan under one millisecond", () => {
    const prompt = "Summarize this project update and list its open questions. ".repeat(38);
    scanText(prompt, DEFAULT_POLICY);
    const durations = Array.from({ length: 7 }, () => {
      const startedAt = performance.now();
      scanText(prompt, DEFAULT_POLICY);
      return performance.now() - startedAt;
    }).sort((left, right) => left - right);

    expect(durations[3]).toBeLessThan(1);
  });

  it("detects and redacts PII", () => {
    const result = scanText("Email John at john@example.com or 415-555-0101.", DEFAULT_POLICY);

    expect(result.findingTypes).toEqual(expect.arrayContaining(["email", "phone"]));
    expect(result.redactedText).toContain("[EMAIL]");
    expect(result.redactedText).toContain("[PHONE]");
  });

  it("blocks secrets under balanced policy", () => {
    const result = scanText(
      "DATABASE_URL=postgres://user:pass@example.com/db password=CorrectHorseBattery42",
      DEFAULT_POLICY
    );
    const decision = decidePolicy(result, DEFAULT_POLICY);

    expect(result.findingTypes).toEqual(expect.arrayContaining(["database_url", "password"]));
    expect(decision.action).toBe("block");
    expect(result.redactedText).toContain("password=[PASSWORD]");
  });

  it("blocks secrets even when the light preset is selected", () => {
    const lightPolicy = { ...DEFAULT_POLICY, preset: "light" as const };
    const result = scanText("DATABASE_URL=postgres://user:realPass9382@example.com/db", lightPolicy);

    expect(decidePolicy(result, lightPolicy).action).toBe("block");
  });

  it("detects quoted passphrases with spaces", () => {
    const result = scanText('passphrase="correct horse battery staple"', DEFAULT_POLICY);

    expect(result.findingTypes).toContain("password");
    expect(result.redactedText).toContain('passphrase="[PASSWORD]"');
  });

  it("detects custom terms", () => {
    const result = scanText("Send Project Atlas notes to Claude.", {
      customTerms: ["Project Atlas"]
    });

    expect(result.findingTypes).toContain("custom_term");
    expect(result.redactedText).toContain("[SENSITIVE_TERM]");
  });

  it("does not flag invalid credit-card-like numbers", () => {
    const result = scanText("Reference number 1234 5678 9012 3456 is public.", DEFAULT_POLICY);

    expect(result.findingTypes).not.toContain("credit_card");
  });

  it("does not flag repeated-digit card placeholders that pass Luhn", () => {
    const result = scanText("Placeholder card 0000 0000 0000 0000.", DEFAULT_POLICY);

    expect(result.findingTypes).not.toContain("credit_card");
  });

  it("does not flag impossible North American phone numbers", () => {
    const result = scanText("Placeholder phone 000-000-0000.", DEFAULT_POLICY);

    expect(result.findingTypes).not.toContain("phone");
  });

  it("rejects structurally invalid SSNs", () => {
    const result = scanText(
      "Examples: 000-12-3456, 666-12-3456, 900-12-3456, 123-00-3456, and SSN 123-45-0000.",
      DEFAULT_POLICY
    );

    expect(result.findingTypes).not.toContain("ssn");
  });

  it("detects structurally valid SSNs", () => {
    const result = scanText("SSN: 123-45-6789", DEFAULT_POLICY);

    expect(result.findingTypes).toContain("ssn");
    expect(result.redactedText).toContain("SSN: [SSN]");
  });

  it("detects obfuscated email and international phone formats", () => {
    const result = scanText("Reach jane [at] example [dot] com or +44 20 7946 0958 ext 42.", DEFAULT_POLICY);

    expect(result.findingTypes).toEqual(expect.arrayContaining(["email", "phone"]));
    expect(result.redactedText).toContain("[EMAIL]");
    expect(result.redactedText).toContain("[PHONE]");
  });

  it("detects contextual identity and healthcare values", () => {
    const result = scanText(
      "DOB: 1984-02-17, passport number X12345678, MRN 77-42199, home address 742 Evergreen Terrace.",
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(
      expect.arrayContaining(["date_of_birth", "government_id", "health_data", "physical_address"])
    );
    expect(result.redactedText).toContain("[DOB]");
    expect(result.redactedText).toContain("[GOVERNMENT_ID]");
    expect(result.redactedText).toContain("[HEALTH_DATA]");
    expect(result.redactedText).toContain("[ADDRESS]");
  });

  it("detects extended street suffixes in physical addresses", () => {
    const result = scanText(
      "Offices: 1600 Amphitheatre Pkwy, 111 Monument Cir, 800 Nicollet Mall, and 450 Bayshore Highway.",
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "physical_address")).toHaveLength(4);
    expect(result.redactedText).toBe("Offices: [ADDRESS], [ADDRESS], [ADDRESS], and [ADDRESS].");
  });

  it("stops database_url matching at CSV comma boundaries", () => {
    const result = scanText(
      "ACC-1,postgres://billing_svc:x9K2mP7qR4vW@pg.internal:5432/ledger,Pending\nACC-2,redis://:r7K3pM9qV2wZ@cache.internal:6379,Active",
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "database_url")).toHaveLength(2);
    expect(result.redactedText).toBe("ACC-1,[DATABASE_URL],Pending\nACC-2,[DATABASE_URL],Active");
  });

  it("detects structured geographic identifiers below state level", () => {
    const result = scanText(
      [
        JSON.stringify({
          patient_city: "Boston",
          memberCounty: "Middlesex",
          homeZip: "02139",
          postal_code: "94105-1234"
        }),
        "Mailing address: PO Box 1234"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "physical_address")).toHaveLength(5);
    expect(result.redactedText).toContain('"patient_city":"[ADDRESS]"');
    expect(result.redactedText).toContain('"memberCounty":"[ADDRESS]"');
    expect(result.redactedText).toContain('"homeZip":"[ADDRESS]"');
    expect(result.redactedText).toContain('"postal_code":"[ADDRESS]"');
    expect(result.redactedText).toContain("Mailing address: [ADDRESS]");

    const strictDecision = decidePolicy(result, { ...DEFAULT_POLICY, preset: "strict", allowSendAnyway: false });
    expect(strictDecision.action).toBe("block");
    expect(strictDecision.blockedTypes).toContain("physical_address");
  });

  it("detects HIPAA certificate, vehicle, and biometric identifiers", () => {
    const result = scanText(
      [
        "Medical license number MD-4458127 is attached to the claim.",
        "Vehicle VIN 1HGCM82633A004352 and license plate 7ABC123 were logged for transport.",
        JSON.stringify({ fingerprintId: "fp-9a8b7c6d5e4f", voiceprint_hash: "vp_0123456789abcdef" })
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(
      expect.arrayContaining(["certificate_license", "vehicle_identifier", "biometric_identifier"])
    );
    expect(result.redactedText).toContain("Medical license number [CERTIFICATE_LICENSE]");
    expect(result.redactedText).toContain("Vehicle VIN [VEHICLE_ID]");
    expect(result.redactedText).toContain("license plate [VEHICLE_ID]");
    expect(result.redactedText).toContain('"fingerprintId":"[BIOMETRIC_ID]"');
    expect(result.redactedText).toContain('"voiceprint_hash":"[BIOMETRIC_ID]"');

    const strictDecision = decidePolicy(result, { ...DEFAULT_POLICY, preset: "strict", allowSendAnyway: false });
    expect(strictDecision.action).toBe("block");
    expect(strictDecision.blockedTypes).toEqual(
      expect.arrayContaining(["certificate_license", "vehicle_identifier", "biometric_identifier"])
    );
  });

  it("redacts patient identifiers and diagnosis codes, not only their labels", () => {
    const result = scanText("Patient ID PT-778899 and diagnosis code E11.9 are in the referral.", DEFAULT_POLICY);

    expect(result.findingTypes).toContain("health_data");
    expect(result.redactedText).not.toContain("PT-778899");
    expect(result.redactedText).not.toContain("E11.9");
  });

  it("detects structured medical record and health-plan identifiers", () => {
    const result = scanText(
      JSON.stringify({
        medicalRecordNumber: "MRN-987654",
        memberId: "MEM-123456",
        policyNumber: "POL-778899",
        beneficiary_id: "BEN-443322",
        subscriberId: "SUB-112233",
        insurance_id: "INS-665544"
      }),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "health_data")).toHaveLength(6);
    expect(result.redactedText).toContain('"medicalRecordNumber":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"memberId":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"policyNumber":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"beneficiary_id":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"subscriberId":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"insurance_id":"[HEALTH_DATA]"');
  });

  it("redacts explicit patient and member names as PHI values", () => {
    const result = scanText(
      ["Patient Name: Jane Doe", JSON.stringify({ patient_name: "Maria Chen", memberName: "Alan Turing" })].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "health_data")).toHaveLength(3);
    expect(result.redactedText).toContain("Patient Name: [HEALTH_DATA]");
    expect(result.redactedText).toContain('"patient_name":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"memberName":"[HEALTH_DATA]"');
    expect(result.redactedText).not.toContain("Jane Doe");
    expect(result.redactedText).not.toContain("Maria Chen");
    expect(result.redactedText).not.toContain("Alan Turing");
  });

  it("redacts insured, subscriber, guarantor, and clinician names", () => {
    const result = scanText(
      JSON.stringify({
        insuredName: "Jane O'Connor",
        subscriber_name: "John Smith",
        guarantorName: "Maria Chen",
        policyHolderName: "Ada Lovelace",
        physicianName: "Dr. Alan Turing",
        referring_provider: "Grace Hopper"
      }),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "health_data")).toHaveLength(6);
    expect(result.redactedText).toContain('"insuredName":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"subscriber_name":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"guarantorName":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"policyHolderName":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"physicianName":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"referring_provider":"[HEALTH_DATA]"');
  });

  it("does not flag impossible calendar dates as dates of birth", () => {
    const result = scanText("DOB: 2026-02-30, birth date 13/40/1980, and DOB Feb 30, 1980.", DEFAULT_POLICY);

    expect(result.findingTypes).not.toContain("date_of_birth");
  });

  it("does not flag future dates as dates of birth", () => {
    const result = scanText("DOB: 2099-01-01.", DEFAULT_POLICY);

    expect(result.findingTypes).not.toContain("date_of_birth");
  });

  it("detects DOB values in structured field names", () => {
    const result = scanText(
      JSON.stringify({
        dateOfBirth: "1984-02-17",
        birthDate: "02/17/1984",
        date_of_birth: "Feb 17, 1984"
      }),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "date_of_birth")).toHaveLength(3);
    expect(result.redactedText).toContain('"dateOfBirth":"[DOB]"');
    expect(result.redactedText).toContain('"birthDate":"[DOB]"');
    expect(result.redactedText).toContain('"date_of_birth":"[DOB]"');
  });

  it("redacts HIPAA admission discharge death dates and ages over 89", () => {
    const result = scanText(
      [
        "Admission date: 06/12/2026, discharge date 2026-06-13, date of death Jun 14, 2026.",
        JSON.stringify({ patient_age: 92, memberAge: 104 })
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "health_data")).toHaveLength(5);
    expect(result.redactedText).toContain("Admission date: [HEALTH_DATA]");
    expect(result.redactedText).toContain("discharge date [HEALTH_DATA]");
    expect(result.redactedText).toContain("date of death [HEALTH_DATA]");
    expect(result.redactedText).toContain('"patient_age":[HEALTH_DATA]');
    expect(result.redactedText).toContain('"memberAge":[HEALTH_DATA]');
  });

  it("redacts structured healthcare event dates including future appointments", () => {
    const result = scanText(
      JSON.stringify({
        appointmentDate: "2099-01-15",
        service_date: "2026-06-14",
        procedureDate: "06/30/2026",
        encounter_date: "Jun 12, 2026",
        specimenCollectionDate: "2026-06-10",
        claimDate: "2026-06-11",
        surgeryDate: "2026-02-30"
      }),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "health_data")).toHaveLength(6);
    expect(result.redactedText).toContain('"appointmentDate":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"service_date":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"procedureDate":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"encounter_date":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"specimenCollectionDate":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"claimDate":"[HEALTH_DATA]"');
    expect(result.redactedText).toContain('"surgeryDate":"2026-02-30"');
  });

  it("does not flag generic ages or dates without health context", () => {
    const result = scanText("Warehouse age: 92 days. Release date: 2026-06-13.", DEFAULT_POLICY);

    expect(result.findingTypes).not.toContain("health_data");
  });

  it("detects vendor tokens and OAuth assignments", () => {
    const fakePat = ["github", "pat", "11AA22BB33CC44DD55EE66FF77GG88HH99II00JJ"].join("_");
    const result = scanText(`${fakePat} and access_token=ya29.A0AfH6SMBBBBBBBBBBBBBBBBBBBBBBBBBB`, DEFAULT_POLICY);

    expect(result.findingTypes).toEqual(expect.arrayContaining(["api_key", "oauth_token"]));
    expect(result.redactedText).toContain("[API_KEY]");
    expect(result.redactedText).toContain("access_token=[OAUTH_TOKEN]");
  });

  it("detects JSON-style secret assignments with quoted keys", () => {
    const result = scanText(
      JSON.stringify({
        password: "CorrectHorseBattery42",
        client_secret: "clientSecretValue1234567890",
        access_token: "ya29.A0AfH6SMBBBBBBBBBBBBBBBBBBBBBBBBBB"
      }),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(expect.arrayContaining(["password", "api_key", "oauth_token"]));
    expect(result.redactedText).toContain('"password":"[PASSWORD]"');
    expect(result.redactedText).toContain('"client_secret":"[API_KEY]"');
    expect(result.redactedText).toContain('"access_token":"[OAUTH_TOKEN]"');
  });

  it("detects env-style prefixed passwords and framework secrets", () => {
    const result = scanText(
      [
        "DATABASE_PASSWORD=dbPasswordValue12345",
        "PGPASSWORD=postgresPasswordValue12345",
        "redis.password: redisPasswordValue12345",
        "NEXTAUTH_SECRET=nextAuthSecretValue1234567890",
        JSON.stringify({ jwt_secret: "jwtSecretValue1234567890" })
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(expect.arrayContaining(["password", "api_key"]));
    expect(result.findings.filter((finding) => finding.type === "password")).toHaveLength(3);
    expect(result.findings.filter((finding) => finding.type === "api_key")).toHaveLength(2);
    expect(result.redactedText).toContain("DATABASE_PASSWORD=[PASSWORD]");
    expect(result.redactedText).toContain("PGPASSWORD=[PASSWORD]");
    expect(result.redactedText).toContain("redis.password: [PASSWORD]");
    expect(result.redactedText).toContain("NEXTAUTH_SECRET=[API_KEY]");
    expect(result.redactedText).toContain('"jwt_secret":"[API_KEY]"');
  });

  it("detects private network and crypto wallet identifiers", () => {
    const result = scanText(
      "Internal host 10.42.0.15 has MAC aa:bb:cc:dd:ee:ff and wallet 0x52908400098527886E0F7030069857D2E4169EE7.",
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(expect.arrayContaining(["ip_address", "device_identifier", "crypto_wallet"]));
  });

  it("detects labeled device serial numbers and mobile device IDs", () => {
    const result = scanText(
      [
        "Device serial number SN-A1B2C3D4E5F6 belongs to the remote monitor.",
        "IMEI 490154203237518 and MEID A0000024B2C3D4 were copied from the handset.",
        JSON.stringify({ deviceId: "dev-9f8e7d6c5b4a", udid: "00008110-001C195E0E91801E" })
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "device_identifier")).toHaveLength(5);
    expect(result.findingTypes).not.toContain("credit_card");
    expect(result.redactedText).toContain("Device serial number [DEVICE_ID]");
    expect(result.redactedText).toContain("IMEI [DEVICE_ID]");
    expect(result.redactedText).toContain("MEID [DEVICE_ID]");
    expect(result.redactedText).toContain('"deviceId":"[DEVICE_ID]"');
    expect(result.redactedText).toContain('"udid":"[DEVICE_ID]"');
  });

  it("detects contextual online identifiers including public IPv4 and IPv6", () => {
    const result = scanText(
      "Patient portal IP address 203.0.113.42 and IPv6 2001:db8:85a3::8a2e:370:7334.",
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toContain("ip_address");
    expect(result.redactedText).toContain("[IP_ADDRESS]");
  });

  it("detects labeled patient, profile, and face image URLs", () => {
    const result = scanText(
      [
        "Patient portal URL: https://portal.example.com/patient/rai?record=MRN-77",
        JSON.stringify({
          profileUrl: "https://crm.example.com/members/abc-123",
          face_photo_url: "https://cdn.example.com/faces/jane-doe.jpg"
        }),
        "Reference https://docs.example.com/help remains available."
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "web_url")).toHaveLength(3);
    expect(result.redactedText).toContain("[HEALTH_DATA] URL: [WEB_URL]");
    expect(result.redactedText).toContain('"profileUrl":"[WEB_URL]"');
    expect(result.redactedText).toContain('"face_photo_url":"[WEB_URL]"');
    expect(result.redactedText).toContain("Reference https://docs.example.com/help remains available.");

    const strictDecision = decidePolicy(result, { ...DEFAULT_POLICY, preset: "strict", allowSendAnyway: false });
    expect(strictDecision.action).toBe("block");
    expect(strictDecision.blockedTypes).toContain("web_url");
  });

  it("does not flag public IPv4 addresses without identifier context or placeholder passwords", () => {
    const result = scanText(
      "Docs use 8.8.8.8, password=changeme, and DATABASE_PASSWORD=example as public examples.",
      DEFAULT_POLICY
    );

    expect(result.findingTypes).not.toContain("ip_address");
    expect(result.findingTypes).not.toContain("password");
  });

  it("does not flag obvious placeholder credential values", () => {
    const result = scanText(
      [
        "API_KEY=your_api_key_here",
        "SECRET_KEY=redacted_secret_value",
        "TOKEN=dummy_token_value",
        "AUTH_TOKEN=placeholder-token-value",
        "SERVICE_TOKEN=example_token_here",
        "NPM_TOKEN=xxxx-xxxx-xxxx-xxxx",
        "NODE_AUTH_TOKEN=0000-0000-0000-0000"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).not.toContain("api_key");
    expect(result.findingTypes).not.toContain("oauth_token");
    expect(result.findingTypes).not.toContain("high_entropy_secret");
  });

  it("does not flag template or bracketed placeholder secrets", () => {
    const result = scanText(
      [
        "API_KEY=${OPENAI_API_KEY}",
        "TOKEN={{AUTH_TOKEN}}",
        "SESSION_TOKEN=<session-token>",
        "Authorization: Bearer <token>",
        "Authorization: Basic dXNlcjpwYXNzd29yZA==",
        "DATABASE_URL=postgres://user:%24%7BDATABASE_PASSWORD%7D@example.com/db"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).not.toContain("api_key");
    expect(result.findingTypes).not.toContain("bearer_token");
    expect(result.findingTypes).not.toContain("basic_auth");
    expect(result.findingTypes).not.toContain("database_url");
  });

  it("detects financial account identifiers beyond US cards", () => {
    const result = scanText(
      "Wire funds to IBAN GB82 WEST 1234 5698 7654 32, SWIFT DEUTDEFF, CVV 123, PIN 1234.",
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(expect.arrayContaining(["iban", "swift_bic", "card_security_code", "pin"]));
    expect(result.redactedText).toContain("[IBAN]");
    expect(result.redactedText).toContain("[SWIFT_BIC]");
    expect(result.redactedText).toContain("[CVV]");
    expect(result.redactedText).toContain("[PIN]");
  });

  it("detects modern provider token formats and private key blocks", () => {
    const result = scanText(
      [
        ["STRIPE_SECRET_KEY=", "sk", "_live_51Mabcdefghijklmnopqrstuvwx"].join(""),
        ["SUPABASE_ACCESS_TOKEN=", "sbp", "_0123456789abcdef0123456789abcdef01234567"].join(""),
        ["PADDLE_API_KEY=", "pdl", "_live_0123456789abcdef0123456789abcdef"].join(""),
        ["PADDLE_SANDBOX_API_KEY=", "pdl", "_sdbx_apikey_01kvmv3t774tvexnbpxw9347tv_x15j67xPJftehgz4y8hV90_AJa"].join(
          ""
        ),
        ["OPENROUTER_API_KEY=", "sk", "-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"].join(
          ""
        ),
        ["VERCEL_BLOB_RW=", "vercel", "_blob_rw_0123456789abcdef0123456789abcdef"].join(""),
        ["-----BEGIN PGP ", "PRIVATE KEY BLOCK-----\\nabc\\n-----END PGP PRIVATE KEY BLOCK-----"].join("")
      ].join("\\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(expect.arrayContaining(["api_key", "private_key"]));
    expect(result.redactedText).toContain("STRIPE_SECRET_KEY=[API_KEY]");
    expect(result.redactedText).toContain("SUPABASE_ACCESS_TOKEN=[API_KEY]");
    expect(result.redactedText).toContain("PADDLE_API_KEY=[API_KEY]");
    expect(result.redactedText).toContain("PADDLE_SANDBOX_API_KEY=[API_KEY]");
    expect(result.redactedText).toContain("OPENROUTER_API_KEY=[API_KEY]");
    expect(result.redactedText).toContain("VERCEL_BLOB_RW=[API_KEY]");
    expect(result.redactedText).toContain("[PRIVATE_KEY]");
  });

  it("detects framework signing and master-key assignments", () => {
    const result = scanText(
      [
        "JWT_SIGNING_KEY=jwtSigningSecretValue1234567890",
        "RAILS_MASTER_KEY=railsMasterKeyValue1234567890",
        "PRIVATE_KEY_B64=cHJpdmF0ZUtleVZhbHVlMTIzNDU2Nzg5MA=="
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "api_key")).toHaveLength(3);
    expect(result.redactedText).toContain("JWT_SIGNING_KEY=[API_KEY]");
    expect(result.redactedText).toContain("RAILS_MASTER_KEY=[API_KEY]");
    expect(result.redactedText).toContain("PRIVATE_KEY_B64=[API_KEY]");
  });

  it("detects standalone vendor API keys without relying on assignment labels", () => {
    const result = scanText(
      [
        ["pdl", "_sdbx_apikey_01kvmv3t774tvexnbpxw9347tv_x15j67xPJftehgz4y8hV90_AJa"].join(""),
        ["sk", "-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"].join("")
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "api_key")).toHaveLength(2);
    expect(result.redactedText).toBe("[API_KEY]\n[API_KEY]");
  });

  it("detects AI and SaaS vendor API key prefixes without assignment labels", () => {
    const result = scanText(
      [
        ["gsk", "_0123456789abcdefghijklmnopqrstuv"].join(""),
        ["pplx", "-0123456789abcdefghijklmnopqrstuv"].join(""),
        ["pcsk", "_0123456789abcdefghijklmnopqrstuv"].join(""),
        ["lin", "_api_0123456789abcdefghijklmnopqrstuv"].join(""),
        ["ntn", "_0123456789abcdefghijklmnopqrstuv"].join("")
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "api_key")).toHaveLength(5);
    expect(result.redactedText).toBe("[API_KEY]\n[API_KEY]\n[API_KEY]\n[API_KEY]\n[API_KEY]");
  });

  it("detects JDBC and ADO-style database connection strings with passwords", () => {
    const result = scanText(
      [
        "JDBC_DATABASE_URL=jdbc:postgresql://db.internal:5432/app?user=reporter&password=CorrectHorseBattery42&ssl=true",
        "SQL_CONN=Server=tcp:db.example.com,1433;Initial Catalog=prod;User ID=app;Password=CorrectHorseBattery42;Encrypt=True"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "database_url")).toHaveLength(2);
    expect(result.redactedText).toContain("JDBC_DATABASE_URL=[DATABASE_URL]");
    expect(result.redactedText).toContain("SQL_CONN=[DATABASE_URL]");
    expect(result.redactedText).not.toContain("CorrectHorseBattery42");
  });

  it("ignores JDBC and ADO-style database strings with placeholder passwords", () => {
    const result = scanText(
      [
        "jdbc:postgresql://db.example.com/app?user=user&password=password&ssl=true",
        "Server=tcp:db.example.com,1433;User ID=user;Password=password;Encrypt=True"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).not.toContain("database_url");
  });

  it("ignores documentation database URLs with placeholder credentials", () => {
    const result = scanText(
      [
        "postgres://user:password@example.com/db",
        "mysql://example:example@localhost/app",
        "redis://root:password@cache.example.com:6379/0",
        "postgres://postgres:postgres@localhost/app",
        "mysql://admin:admin@localhost/app",
        "mongodb://demo:demo@localhost/app"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).not.toContain("database_url");
    expect(result.findingTypes).not.toContain("email");
  });

  it("still detects database URLs with real embedded passwords", () => {
    const result = scanText("postgres://app_user:CorrectHorseBattery42@db.example.com:5432/prod", DEFAULT_POLICY);

    expect(result.findingTypes).toContain("database_url");
    expect(result.redactedText).toBe("[DATABASE_URL]");
  });

  it("detects npm and Yarn registry auth token assignments", () => {
    const result = scanText(
      [
        "_authToken=npmRegistryTokenValue1234567890",
        "npm_token=npmTokenValue1234567890",
        "yarn_npm_auth_token=yarnTokenValue1234567890",
        "node_auth_token=nodeTokenValue1234567890"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "api_key")).toHaveLength(4);
    expect(result.redactedText).toContain("_authToken=[API_KEY]");
    expect(result.redactedText).toContain("npm_token=[API_KEY]");
    expect(result.redactedText).toContain("yarn_npm_auth_token=[API_KEY]");
    expect(result.redactedText).toContain("node_auth_token=[API_KEY]");
  });

  it("detects plain token labels when the value is not a placeholder", () => {
    const result = scanText(
      [
        "TOKEN=prodSessionTokenValue1234567890",
        "token: tokenSecretValue1234567890",
        "Authorization: Basic c3ZjOnN1cGVyU2VjcmV0NDI="
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "api_key")).toHaveLength(2);
    expect(result.findingTypes).toContain("basic_auth");
    expect(result.redactedText).toContain("TOKEN=[API_KEY]");
    expect(result.redactedText).toContain("token: [API_KEY]");
    expect(result.redactedText).toContain("Authorization: Basic [BASIC_AUTH]");
  });

  it("detects URL query-string secrets and auth credentials", () => {
    const result = scanText(
      [
        "Callback https://example.com/cb?access_token=ya29.A0AfH6SMAAAAAAAAAAAAAAAAAAAAAAAA&state=ok",
        ["Webhook https://api.example.com/hook?api_key=", "sk", "_test_51Mabcdefghijklmnopqrstuvwx"].join(""),
        "Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==",
        "Fetch https://deploy-user:s3cr3tpass@example.com/releases"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(
      expect.arrayContaining(["oauth_token", "api_key", "basic_auth", "url_credential"])
    );
    expect(result.redactedText).toContain("access_token=[OAUTH_TOKEN]");
    expect(result.redactedText).toContain("api_key=[API_KEY]");
    expect(result.redactedText).toContain("Authorization: Basic [BASIC_AUTH]");
    expect(result.redactedText).toContain("https://[URL_CREDENTIAL]@example.com/releases");
  });

  it("detects JSON-style API key and Basic auth headers", () => {
    const result = scanText(
      JSON.stringify({
        Authorization: "Basic dXNlcjpzdXBlcnNlY3JldA==",
        "x-api-key": "headerSecretValue1234567890"
      }),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(expect.arrayContaining(["basic_auth", "api_key"]));
    expect(result.redactedText).toContain('"Authorization":"Basic [BASIC_AUTH]"');
    expect(result.redactedText).toContain('"x-api-key":"[API_KEY]"');
  });

  it("detects Docker config auth blobs that encode username and password", () => {
    const result = scanText(
      JSON.stringify({
        auths: {
          "registry.example.com": {
            auth: "c3ZjOmRvY2tlclBhc3MxMjM0NQ=="
          }
        }
      }),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toContain("basic_auth");
    expect(result.redactedText).toContain('"auth":"[BASIC_AUTH]"');
  });

  it("detects bearer tokens with RFC 6750 b64token punctuation and padding", () => {
    const result = scanText(
      JSON.stringify({
        Authorization: "Bearer mF_9.B5f-4.1JqM/abcdefghijklmnopqrstuvwxyz=="
      }),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toContain("bearer_token");
    expect(result.redactedText).toContain('"Authorization":"Bearer [BEARER_TOKEN]"');
  });

  it("detects URL credentials on localhost and IP hosts", () => {
    const result = scanText(
      [
        "Fetch http://admin:localSecret42@localhost:8080/health",
        "Call https://svc:ipSecret42@10.0.0.5/api",
        "Probe https://svc:v6Secret42@[2001:db8::1]/api"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "url_credential")).toHaveLength(3);
    expect(result.redactedText).not.toContain("localSecret42");
    expect(result.redactedText).not.toContain("ipSecret42");
    expect(result.redactedText).not.toContain("v6Secret42");
  });

  it("ignores URL credentials that use documentation placeholder passwords", () => {
    const result = scanText(
      [
        "Fetch https://user:password@example.com/releases",
        "Fetch https://example:example@example.com/releases",
        "Fetch https://user:pass%77ord@example.com/releases"
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).not.toContain("url_credential");
    expect(result.findingTypes).not.toContain("email");
  });

  it("detects webhook URLs and signing secrets embedded in paths or prefixes", () => {
    const result = scanText(
      [
        ["Slack hook https://hooks.", "slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"].join(""),
        [
          "Discord hook https://discord.com/api/",
          "webhooks/123456789012345678/",
          "abcdefghijklmnopqrstuvwxyzABCDEFGHIJK"
        ].join(""),
        ["STRIPE_WEBHOOK_SECRET=", "whsec", "_abcdefghijklmnopqrstuvwxyzABCDEF"].join("")
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(expect.arrayContaining(["webhook_url", "api_key"]));
    expect(result.redactedText).toContain("Slack hook [WEBHOOK_URL]");
    expect(result.redactedText).toContain("Discord hook [WEBHOOK_URL]");
    expect(result.redactedText).toContain("STRIPE_WEBHOOK_SECRET=[API_KEY]");
  });

  it("detects cloud connection strings and session cookies", () => {
    const result = scanText(
      [
        [
          "AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=acctprod;AccountKey=",
          "AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AB==",
          ";EndpointSuffix=core.windows.net"
        ].join(""),
        ["Cookie: sessionid=", "abc123DEF456ghi789JKL012mno345PQR678stu901", "; theme=light"].join("")
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(expect.arrayContaining(["cloud_connection_string", "session_cookie"]));
    expect(result.redactedText).toContain("AZURE_STORAGE_CONNECTION_STRING=[CLOUD_CONNECTION_STRING]");
    expect(result.redactedText).toContain("sessionid=[SESSION_COOKIE]");
  });

  it("detects Azure Storage SAS credentials in URLs and assignments", () => {
    const result = scanText(
      [
        [
          "Download https://account.blob.core.windows.net/container/report.csv?",
          "sv=2024-11-04&se=2026-06-15T00%3A00%3A00Z&sr=b&sp=r&sig=",
          "AbCdEf0123456789AbCdEf0123456789AbCdEf%3D"
        ].join(""),
        [
          "SharedAccessSignature=sv=2024-11-04&ss=b&srt=sco&sp=rwdlacupiytfx&se=2026-06-15T00%3A00%3A00Z&sig=",
          "ZyXwVu9876543210ZyXwVu9876543210ZyXwVu%3D"
        ].join(""),
        [
          "Sovereign https://account.blob.core.usgovcloudapi.net/container/report.csv?",
          "sv=2024-11-04&se=2026-06-15T00%3A00%3A00Z&sr=b&sp=r&sig=",
          "GovCloud0123456789GovCloud0123456789GovCloud%3D"
        ].join(""),
        [
          "AccountName=acctgov;DefaultEndpointsProtocol=http;EndpointSuffix=core.usgovcloudapi.net;AccountKey=",
          "AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AB==",
          ";"
        ].join("")
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toContain("cloud_connection_string");
    expect(result.findings.filter((finding) => finding.type === "cloud_connection_string")).toHaveLength(4);
    expect(result.redactedText).not.toContain("AbCdEf0123456789");
    expect(result.redactedText).not.toContain("ZyXwVu9876543210");
    expect(result.redactedText).not.toContain("GovCloud0123456789");
  });

  it("detects AWS secret access keys and encrypted private keys", () => {
    const result = scanText(
      [
        ["AWS_SECRET_ACCESS_KEY=", "wJalrXUtnFEMI/", "K7MDENG/bPxRfiCY", "EXAMPLEKEY"].join(""),
        ["-----BEGIN ENCRYPTED ", "PRIVATE KEY-----\\nabc\\n-----END ENCRYPTED PRIVATE KEY-----"].join("")
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toEqual(expect.arrayContaining(["api_key", "private_key"]));
    expect(result.redactedText).toContain("AWS_SECRET_ACCESS_KEY=[API_KEY]");
    expect(result.redactedText).toContain("[PRIVATE_KEY]");
  });

  it("detects Set-Cookie session tokens with secure host prefixes", () => {
    const result = scanText(
      ["Set-Cookie: __Host-next-auth.session-token=", "abc123DEF456ghi789JKL012mno345PQR678stu901", "; Path=/"].join(
        ""
      ),
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toContain("session_cookie");
    expect(result.redactedText).toContain("__Host-next-auth.session-token=[SESSION_COOKIE]");
  });

  it("detects common framework session cookie names with 16-character IDs", () => {
    const result = scanText(
      "Set-Cookie: JSESSIONID=0123456789ABCDEF; HttpOnly\nCookie: PHPSESSID=fedcba9876543210",
      DEFAULT_POLICY
    );

    expect(result.findingTypes).toContain("session_cookie");
    expect(result.redactedText).toContain("JSESSIONID=[SESSION_COOKIE]");
    expect(result.redactedText).toContain("PHPSESSID=[SESSION_COOKIE]");
  });

  it("detects session tokens in URLs and JSON payloads", () => {
    const result = scanText(
      [
        "Open https://app.example.com/callback?session_id=abc123DEF456ghi789JKL012mno345",
        JSON.stringify({ sessionToken: "tok_abc123DEF456ghi789JKL012mno345" })
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "session_cookie")).toHaveLength(2);
    expect(result.redactedText).toContain("session_id=[SESSION_COOKIE]");
    expect(result.redactedText).toContain('"sessionToken":"[SESSION_COOKIE]"');
  });

  it("detects framework session cookie names with prefixed session keys", () => {
    const result = scanText(
      [
        "Cookie: laravel_session=eyJpdiI6ImFiYzEyM0RFRjQ1NmdoaTc4OUpLTDAxMm1ubzM0NSJ9; theme=light",
        "Set-Cookie: _app_session=BAh7CEkiD3Nlc3Npb25faWQGOgZFVEkiJWFjYjEyM0RFRjQ1NmdoaTc4OUpLTDAxMm1ubzM0NQ; Path=/",
        "Cookie: rack.session=abc123DEF456ghi789JKL012mno345PQR678stu901",
        "Docs mention session=morning as a planning label."
      ].join("\n"),
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "session_cookie")).toHaveLength(3);
    expect(result.redactedText).toContain("laravel_session=[SESSION_COOKIE]");
    expect(result.redactedText).toContain("_app_session=[SESSION_COOKIE]");
    expect(result.redactedText).toContain("rack.session=[SESSION_COOKIE]");
    expect(result.redactedText).toContain("session=morning");
  });

  it("does not block credential-free database connection URIs", () => {
    const result = scanText(
      "Public examples: postgresql://db.example.com/app and mongodb://localhost:27017/catalog.",
      DEFAULT_POLICY
    );

    expect(result.findingTypes).not.toContain("database_url");
  });

  it("detects database URIs only when they contain embedded passwords", () => {
    const result = scanText(
      "DATABASE_URL=postgresql://app:s3cr3tpass@db.example.com/app CACHE_URL=redis://:cacheSecret42@cache.internal:6379/0",
      DEFAULT_POLICY
    );

    expect(result.findings.filter((finding) => finding.type === "database_url")).toHaveLength(2);
    expect(result.redactedText).not.toContain("s3cr3tpass");
    expect(result.redactedText).not.toContain("cacheSecret42");
  });

  it("does not flag invalid Basic auth placeholders", () => {
    const result = scanText("Docs say Authorization: Basic dXNlcm5hbWVvbmx5 before replacing it.", DEFAULT_POLICY);

    expect(result.findingTypes).not.toContain("basic_auth");
  });

  it("detects custom terms with punctuation and avoids partial word matches", () => {
    const result = scanText("Discuss C++ and Project-Atlas, not atlasian tickets.", {
      customTerms: ["C++", "Project-Atlas", "Atlas"]
    });

    expect(result.redactedText).toContain("[SENSITIVE_TERM]");
    expect(result.redactedText).toContain("atlasian");
    expect(result.findings.filter((finding) => finding.type === "custom_term")).toHaveLength(2);
  });

  it("does not flag generic non-medical uses of health vocabulary", () => {
    const result = scanText("Please be patient while we diagnose the TypeScript build failure.", DEFAULT_POLICY);

    expect(result.findingTypes).not.toContain("health_data");
  });

  it("hashes content without exposing prompt text", async () => {
    const hash = await hashContent("secret prompt");

    expect(hash).toHaveLength(64);
    expect(hash).not.toContain("secret");
  });
});
