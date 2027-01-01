import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import * as zlib from "zlib";
import {
  init,
  Identity,
  isInitialized,
  Login,
  Logout,
  Server,
  Session,
  shutdown,
} from "../dist";
import { createFederation, sso } from "./helpers";

const fixture = (name: string): string =>
  fs.readFileSync(path.join(__dirname, "fixtures", name), "utf-8");

// Errors raised by the native code must reach JavaScript as exceptions: they
// used to abort the whole process.
describe("Native errors", () => {
  let server: Server;

  beforeAll(() => {
    init();
    server = Server.fromBuffers(
      fixture("idp-metadata.xml"),
      fixture("idp-key.pem"),
      fixture("idp-cert.pem")
    );
  });

  test("invalid messages throw a Lasso error", () => {
    expect(() => new Login(server).processAuthnRequestMsg("garbage")).toThrow(
      /Lasso error/
    );
    expect(() => new Login(server).processResponseMsg("garbage")).toThrow(
      /Lasso error/
    );
    expect(() => new Logout(server).processRequestMsg("garbage")).toThrow(
      /Lasso error/
    );
    expect(() => new Logout(server).processResponseMsg("garbage")).toThrow(
      /Lasso error/
    );
  });

  test("calls made in the wrong order throw a Lasso error", () => {
    expect(() => new Login(server).buildAuthnRequestMsg()).toThrow(
      /Lasso error/
    );
    expect(() => new Logout(server).buildRequestMsg()).toThrow(/Lasso error/);
  });

  test("invalid metadata and dumps throw", () => {
    expect(() =>
      server.addProviderFromBuffer("https://sp.example.com", "garbage")
    ).toThrow(/Lasso error/);
    expect(() => Server.fromBuffers("garbage", "garbage", "garbage")).toThrow();
    expect(() => Server.fromDump("garbage")).toThrow();
    expect(() => Identity.fromDump("garbage")).toThrow();
    expect(() => Session.fromDump("garbage")).toThrow();
  });

  test("wrong argument types throw a TypeError", () => {
    const login = new Login(server);
    expect(() =>
      login.processAuthnRequestMsg(undefined as unknown as string)
    ).toThrow(
        expect.objectContaining({ name: "TypeError" })
      );
    expect(() => new Login(undefined as unknown as Server)).toThrow();
  });

  // Lasso itself calls abort() when it reads these messages
  describe("malformed LogoutRequest", () => {
    const logoutRequest = (ids: string): string =>
      `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
        xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0"
        IssueInstant="2027-01-01T00:00:00Z"
        ><saml:Issuer>https://sp.example.com</saml:Issuer>${ids}</samlp:LogoutRequest>`;
    const nameId = "<saml:NameID>user</saml:NameID>";

    test.each([
      ["without NameID", logoutRequest("")],
      ["with a BaseID", logoutRequest("<saml:BaseID/>")],
      ["with two NameID", logoutRequest(nameId + nameId)],
      ["replaced by another document", "<foo/>"],
    ])("%s", (_name, xml) => {
      const base64 = Buffer.from(xml).toString("base64");
      const query = `SAMLRequest=${encodeURIComponent(
        zlib.deflateRawSync(xml).toString("base64")
      )}`;
      const soap = `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>${xml}</s:Body></s:Envelope>`;
      for (const message of [base64, query, soap]) {
        expect(() => new Logout(server).processRequestMsg(message)).toThrow(
          /Lasso error/
        );
      }
    });

    // Each level was read twice
    test("nested requests don't take an exponential time", () => {
      let xml = nameId;
      for (let i = 0; i < 50; i++) {
        xml = `<saml:NameID xsi:type="lasso:LassoSession"><saml:Assertion RemoteProviderID="a"><samlp:LogoutRequest>${xml}</samlp:LogoutRequest></saml:Assertion></saml:NameID>`;
      }
      const message = logoutRequest(xml).replace(
        " ID=",
        ` xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
          xmlns:lasso="http://www.entrouvert.org/namespaces/lasso/0.0" ID=`
      );
      const start = Date.now();
      try {
        new Logout(server).processRequestMsg(
          Buffer.from(message).toString("base64")
        );
      } catch {
        // Accepted or not, only the time matters
      }
      expect(Date.now() - start).toBeLessThan(2000);
    });
  });

  // Same problem with other classes, which can be read from any message
  describe("elements which made Lasso abort", () => {
    const ns = `xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
      xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
      xmlns:lasso="http://www.entrouvert.org/namespaces/lasso/0.0"
      xmlns:ecp="urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp"
      xmlns:paos="urn:liberty:paos:2003-08"
      ID="_1" Version="2.0" IssueInstant="2027-01-01T00:00:00Z"`;
    const issuer = "<saml:Issuer>https://sp.example.com</saml:Issuer>";
    const subject = (xml: string): string =>
      `<saml:Subject><saml:SubjectConfirmation Method="a"><saml:SubjectConfirmationData>${xml}</saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>`;
    const ignoreErrors = (fn: () => void): void => {
      try {
        fn();
      } catch (err) {
        expect((err as Error).message).toMatch(/Lasso error/);
      }
    };

    test.each([
      "samlp:ManageNameIDRequest",
      "ecp:Request",
      "ecp:Response",
      "ecp:RelayState",
      "paos:Request",
      "paos:Response",
      "samlp:LogoutRequest",
    ])("%s", (name) => {
      const element = `<${name}/>`;
      const authnRequest = `<samlp:AuthnRequest ${ns}>${issuer}${subject(element)}</samlp:AuthnRequest>`;
      const response = `<samlp:Response ${ns}>${issuer}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion>${issuer}${subject(element)}<saml:AttributeStatement><saml:Attribute Name="a"><saml:AttributeValue>${element}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`;
      const type = name.replace(":", "").replace(/^s/, "S").replace("amlp", "amlp2");
      const logoutRequest = `<samlp:LogoutRequest ${ns}>${issuer}<saml:NameID xsi:type="lasso:Lasso${type[0].toUpperCase()}${type.slice(1)}"/></samlp:LogoutRequest>`;
      const base64 = (xml: string): string => Buffer.from(xml).toString("base64");

      ignoreErrors(() => new Login(server).processAuthnRequestMsg(base64(authnRequest)));
      ignoreErrors(() => new Login(server).processResponseMsg(base64(response)));
      ignoreErrors(() => new Logout(server).processRequestMsg(base64(logoutRequest)));
    });
  });

  test("validateRequest() without a valid request throws", () => {
    const xml = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1"><saml:NameID>a</saml:NameID></samlp:LogoutRequest>`;
    const logout = new Logout(server);
    expect(() =>
      logout.processRequestMsg(Buffer.from(xml).toString("base64"))
    ).toThrow(/Lasso error/);
    expect(() => logout.validateRequest()).toThrow(/No valid LogoutRequest/);
  });

  // shutdown() stopped OpenSSL, which may be shared with Node.js
  test("init() and Node.js crypto work after shutdown()", () => {
    shutdown();
    expect(isInitialized()).toBe(false);
    expect(crypto.createHash("sha256").update("a").digest("hex")).toMatch(/^ca978112/);
    init();
    shutdown();
    init();
    expect(isInitialized()).toBe(true);
    const { idp, sp } = createFederation();
    expect(sso(idp, sp).spLogin.nameId).toBe("user@example.com");
  });
});
