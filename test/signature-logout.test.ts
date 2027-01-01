import * as crypto from "crypto";
import { deflateRawSync } from "zlib";
import {
  HttpMethod,
  init,
  Login,
  Logout,
  NameIdFormat,
  Server,
  SignatureMethod,
} from "../dist";
import { createFederation, fixture, IDP, queryOf, SP, sso } from "./helpers";

beforeAll(() => {
  init();
});

describe("server.signatureMethod", () => {
  const signingFederation = (): { idp: Server; sp: Server } =>
    createFederation(
      fixture("idp-metadata.xml"),
      fixture("sp-metadata.xml").replace(
        /<SPSSODescriptor(?: AuthnRequestsSigned="\w+")?/,
        '<SPSSODescriptor AuthnRequestsSigned="true"'
      )
    );

  const requestAlgorithm = (sp: Server): string | null => {
    const login = new Login(sp);
    login.initAuthnRequest(IDP);
    return new URL(login.buildAuthnRequestMsg().responseUrl).searchParams.get(
      "SigAlg"
    );
  };

  test.each([
    ["RSA_SHA1", "http://www.w3.org/2000/09/xmldsig#rsa-sha1"],
    ["RSA_SHA256", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"],
    ["RSA_SHA384", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"],
    ["RSA_SHA512", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"],
  ] as const)("%s signs requests and assertions", (name, uri) => {
    const { idp, sp } = signingFederation();
    idp.signatureMethod = SignatureMethod[name];
    sp.signatureMethod = SignatureMethod[name];
    expect(sp.signatureMethod).toBe(SignatureMethod[name]);
    expect(requestAlgorithm(sp)).toBe(uri);

    const { spLogin } = sso(idp, sp);
    expect(spLogin.nameId).toBe("user@example.com");
    expect(spLogin.session?.getAssertions(IDP)[0]).toContain(
      `SignatureMethod Algorithm="${uri}"`
    );
  });

  test("is RSA-SHA256 by default", () => {
    const { idp, sp } = signingFederation();
    expect(sp.signatureMethod).toBe(SignatureMethod.RSA_SHA256);
    expect(requestAlgorithm(sp)).toMatch(/rsa-sha256$/);
    const assertion = sso(idp, sp).spLogin.session?.getAssertions(IDP)[0];
    expect(assertion).toMatch(/SignatureMethod Algorithm="[^"]*rsa-sha256"/);
    expect(assertion).not.toContain("sha1");
  });

  test.each(["RSA_SHA1", "RSA_SHA512"] as const)("%s is kept by dump()", (name) => {
    const { sp } = signingFederation();
    sp.signatureMethod = SignatureMethod[name];
    const restored = Server.fromDump(sp.dump());
    expect(restored.signatureMethod).toBe(SignatureMethod[name]);
    expect(requestAlgorithm(restored)).toBe(requestAlgorithm(sp));
  });

  // 2 and 5 are DSA and HMAC in Lasso
  test.each([0, 2, 5, 4.5, 99, NaN, -1, 2 ** 32 + 4, "4", null, undefined])(
    "refuses %s",
    (value) => {
      const { sp } = signingFederation();
      sp.signatureMethod = SignatureMethod.RSA_SHA256;
      expect(() => {
        sp.signatureMethod = value as SignatureMethod;
      }).toThrow(/signatureMethod/);
      expect(sp.signatureMethod).toBe(SignatureMethod.RSA_SHA256);
    }
  );

  test("does not crash on a Server which is not loaded", () => {
    const server = new Server();
    expect(server.signatureMethod).toBeNull();
    expect(() => {
      server.signatureMethod = SignatureMethod.RSA_SHA256;
    }).toThrow(/Invalid Server/);
  });
});

describe("Content of a received LogoutRequest", () => {
  const expectNothing = (logout: Logout): void => {
    expect(logout.nameId).toBeNull();
    expect(logout.nameIdFormat).toBeNull();
    expect(logout.sessionIndexes).toEqual([]);
  };

  test.each([
    ["HTTP-Redirect", HttpMethod.REDIRECT],
    ["HTTP-POST", HttpMethod.POST],
    ["SOAP", HttpMethod.SOAP],
  ])("%s: names the session to end, before it is given", (_name, method) => {
    const { idp, sp } = createFederation();
    const { idpLogin, spLogin } = sso(idp, sp);
    const logout = new Logout(idp);
    logout.session = idpLogin.session;
    logout.initRequest(SP, method);
    const { responseUrl, responseBody } = logout.buildRequestMsg();

    const received = new Logout(sp);
    expectNothing(received);
    received.processRequestMsg(
      method === HttpMethod.REDIRECT
        ? queryOf(responseUrl)
        : (responseBody as string)
    );
    expect(received.nameId).toBe("user@example.com");
    expect(received.nameIdFormat).toBe(NameIdFormat.EMAIL);
    expect(spLogin.sessionIndex).toBeTruthy();
    expect(received.sessionIndexes).toEqual([spLogin.sessionIndex]);

    received.session = spLogin.session;
    received.validateRequest();
  });

  /** LogoutRequest of the IdP, signed for HTTP-Redirect */
  const signedRequest = (indexes: string[], nameId = "user"): string => {
    const xml = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_${crypto.randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}"><saml:Issuer>${IDP}</saml:Issuer><saml:NameID>${nameId}</saml:NameID>${indexes
      .map((index) => `<samlp:SessionIndex>${index}</samlp:SessionIndex>`)
      .join("")}</samlp:LogoutRequest>`;
    const query = `SAMLRequest=${encodeURIComponent(
      deflateRawSync(xml).toString("base64")
    )}&SigAlg=${encodeURIComponent(
      "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    )}`;
    const signature = crypto
      .sign("sha256", Buffer.from(query), fixture("idp-key.pem"))
      .toString("base64");
    return `${query}&Signature=${encodeURIComponent(signature)}`;
  };

  test.each([[[]], [["one"]], [["one", "two", "three"]]])(
    "session indexes %j",
    (indexes) => {
      const logout = new Logout(createFederation().sp);
      logout.processRequestMsg(signedRequest(indexes));
      expect(logout.nameId).toBe("user");
      expect(logout.nameIdFormat).toBeNull();
      expect(logout.sessionIndexes).toEqual(indexes);
      // Reading must not change the request
      expect(logout.sessionIndexes).toEqual(indexes);
    }
  );

  test("nothing is exposed from a refused request", () => {
    const logout = new Logout(createFederation().sp);
    const genuine = new URLSearchParams(signedRequest(["one"]));
    const forged = new URLSearchParams(signedRequest(["two"], "root"));
    forged.set("Signature", genuine.get("Signature") as string);

    expect(() => logout.processRequestMsg(forged.toString())).toThrow();
    expectNothing(logout);

    // Nor what a previous request left
    logout.processRequestMsg(signedRequest(["one"]));
    expect(logout.nameId).toBe("user");
    expect(() => logout.processRequestMsg(forged.toString())).toThrow();
    expectNothing(logout);
  });
});
