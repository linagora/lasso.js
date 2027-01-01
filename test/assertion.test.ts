import { init, Login, NameIdFormat, type Server } from "../dist";
import {
  audiences,
  conditions,
  confirmation,
  date,
  responseWith,
  signedAssertion,
} from "./forge";
import { createFederation, fixture, IDP, queryOf, SP } from "./helpers";

describe("Content and validity of assertions", () => {
  let idp: Server;
  let sp: Server;

  beforeAll(() => {
    init();
  });

  beforeEach(() => {
    ({ idp, sp } = createFederation());
  });

  function exchange(build: (login: Login) => void) {
    const spLogin = new Login(sp);
    spLogin.initAuthnRequest(IDP);
    const idpLogin = new Login(idp);
    idpLogin.processAuthnRequestMsg(
      queryOf(spLogin.buildAuthnRequestMsg().responseUrl)
    );
    idpLogin.validateRequestMsg();
    idpLogin.setNameId("user@example.com", NameIdFormat.EMAIL);
    build(idpLogin);
    const response = idpLogin.buildResponseMsg().responseBody as string;
    return {
      idpLogin,
      spLogin,
      response,
      xml: Buffer.from(response, "base64").toString(),
    };
  }

  const attributes = [
    {
      name: "urn:oid:0.9.2342.19200300.100.1.3",
      nameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      friendlyName: "mail",
      values: ["user@example.com"],
    },
    { name: "groups", values: ["é & <b>", "", "two"] },
    { name: "empty", values: [] },
  ];

  test.each(["before", "after"])(
    "setAttributes() %s buildAssertion()",
    (order) => {
      const { spLogin, response } = exchange((login) => {
        if (order === "before") login.setAttributes(attributes);
        login.buildAssertion();
        if (order === "after") {
          login.setAttributes([{ name: "old", values: ["x"] }]);
          login.setAttributes(attributes);
        }
      });
      expect(spLogin.attributes).toEqual([]);
      expect(spLogin.sessionIndex).toBeNull();
      spLogin.processResponseMsg(response);
      spLogin.acceptSso();
      expect(spLogin.attributes).toEqual([
        attributes[0],
        {
          ...attributes[1],
          nameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
        },
        {
          ...attributes[2],
          nameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
        },
      ]);
      expect(spLogin.sessionIndex).toBeTruthy();
    }
  );

  test("invalid attributes are refused", () => {
    const login = new Login(idp);
    const invalid: unknown[] = [[{}], [null], [{ name: "a" }], [{ name: "a", values: [1] }]];
    for (const value of invalid) {
      expect(() => login.setAttributes(value as never)).toThrow(
        expect.objectContaining({ name: "TypeError" })
      );
    }
  });

  test("dates are set by default", () => {
    const { xml } = exchange((login) => login.buildAssertion());
    const date = (name: string): number =>
      Date.parse(xml.match(new RegExp(`${name}="([^"]+)"`))?.[1] as string);
    expect(Math.abs(date("AuthnInstant") - Date.now())).toBeLessThan(5000);
    expect(date("NotOnOrAfter") - date("NotBefore")).toBe(360_000);
  });

  test("authentication instant and lifetime can be chosen", () => {
    const { xml } = exchange((login) =>
      login.buildAssertion(undefined, "2027-01-01T00:00:00Z", 60)
    );
    expect(xml).toContain('AuthnInstant="2027-01-01T00:00:00Z"');
    expect(() =>
      new Login(idp).buildAssertion(undefined, undefined, -1)
    ).toThrow(
        expect.objectContaining({ name: "RangeError" })
      );
  });

  test("an assertion for another audience is refused", () => {
    // Same keys and URLs, but another entityID
    const other = createFederation(
      undefined,
      fixture("sp-metadata.xml").replace(
        'entityID="https://sp.example.com"',
        'entityID="https://other.example.com"'
      )
    ).sp;
    const { response } = exchange((login) => login.buildAssertion());
    const login = new Login(other);
    expect(() => login.processResponseMsg(response)).toThrow(/audience/);
    expect(() => login.acceptSso()).toThrow(/No valid response/);
    expect(login.attributes).toEqual([]);
  });

  test("a login can be continued from its dump", () => {
    const { spLogin, response } = exchange((login) => login.buildAssertion());
    const restored = new Login(sp, spLogin.dump());
    restored.processResponseMsg(response);
    restored.acceptSso();
    expect(restored.nameId).toBe("user@example.com");

    const other = new Login(sp);
    other.initAuthnRequest(IDP);
    other.buildAuthnRequestMsg();
    expect(() =>
      new Login(sp, other.dump()).processResponseMsg(response)
    ).toThrow(/Lasso error/);
    expect(() => new Login(sp, "<foo/>")).toThrow();
  });

  describe("conditions of signed assertions", () => {
    const B = "https://b.example.com";
    const C = "https://c.example.com";
    const valid = conditions(audiences(SP));
    const unknown = '<saml:Condition xmlns:x="urn:x" x:y="z"></saml:Condition>';
    const process = (...assertions: string[]): Login => {
      const login = new Login(sp);
      login.processResponseMsg(responseWith(...assertions));
      login.acceptSso();
      return login;
    };

    test.each([
      ["one audience", signedAssertion(valid)],
      ["several audiences", signedAssertion(conditions(audiences(B, SP)))],
      ["an indented audience", signedAssertion(conditions(audiences(`\n  ${SP}\n`)))],
      [
        "our recipient",
        signedAssertion(valid, confirmation(` NotOnOrAfter="${date(60)}" Recipient="${SP}/saml/acs"`)),
      ],
      ["OneTimeUse", signedAssertion(conditions(audiences(SP) + "<saml:OneTimeUse></saml:OneTimeUse>"))],
    ])("accepts %s", (_name, assertion) => {
      expect(process(assertion).nameId).toBe("user");
    });

    test.each([
      ["another audience", signedAssertion(conditions(audiences(B))), /audience/],
      // Lasso ignores this restriction
      ["several other audiences", signedAssertion(conditions(audiences(B, C))), /audience/],
      ["a restriction not satisfied", signedAssertion(conditions(audiences(SP) + audiences(B))), /audience/],
      ["no audience", signedAssertion(conditions("")), /audience/],
      ["no conditions", signedAssertion(""), /audience/],
      // Lasso ignores all the conditions
      ["an unknown condition", signedAssertion(conditions(unknown + audiences(SP))), /unknown condition/],
      ["expired and unknown conditions", signedAssertion(conditions(unknown, -120)), /expired/],
      ["an expired assertion", signedAssertion(conditions(audiences(SP), -61)), /expired/],
      ["an expired confirmation", signedAssertion(valid, confirmation(` NotOnOrAfter="${date(-61)}"`)), /confirmation/],
      ["an invalid date", signedAssertion(valid, confirmation(' NotOnOrAfter="never"')), /confirmation/],
      ["another recipient", signedAssertion(valid, confirmation(` Recipient="${B}/acs"`)), /confirmation/],
      ["another confirmation method", signedAssertion(valid, confirmation("", "holder-of-key")), /confirmation/],
      ["no confirmation", signedAssertion(valid, ""), /confirmation/],
    ])("refuses %s", (_name, assertion, error) => {
      expect(() => process(assertion)).toThrow(error);
    });

    test("refuses several assertions", () => {
      expect(() =>
        process(signedAssertion(valid), signedAssertion(valid, undefined, "b"))
      ).toThrow(/one assertion/);
    });
  });
});
