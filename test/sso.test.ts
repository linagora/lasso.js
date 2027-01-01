import * as path from "path";
import {
  HttpMethod,
  init,
  Login,
  Logout,
  type MessageResult,
  NameIdFormat,
  Server,
} from "../dist";
import { createFederation, fixture, IDP, queryOf, SP, sso } from "./helpers";

describe("SAML exchanges between an IdP and a SP", () => {
  beforeAll(() => {
    init();
  });

  test("a SP can register an IdP from a file", () => {
    const sp = Server.fromBuffers(
      fixture("sp-metadata.xml"),
      fixture("sp-key.pem"),
      fixture("sp-cert.pem")
    );
    sp.addProvider(IDP, path.join(__dirname, "fixtures", "idp-metadata.xml"));
    expect(sp.getProvider(IDP)?.entityId).toBe(IDP);
  });

  test("SSO", () => {
    const { idp, sp } = createFederation();
    const { idpLogin, spLogin } = sso(idp, sp);
    expect(idpLogin.remoteProviderId).toBe(SP);
    expect(spLogin.remoteProviderId).toBe(IDP);
    expect(spLogin.nameId).toBe("user@example.com");
    expect(spLogin.nameIdFormat).toBe(NameIdFormat.EMAIL);
    expect(spLogin.session?.isEmpty).toBe(false);
  });

  test("setNameId() can be called after buildAssertion()", () => {
    const { idp, sp } = createFederation();
    const spLogin = new Login(sp);
    spLogin.initAuthnRequest(IDP);
    const idpLogin = new Login(idp);
    idpLogin.processAuthnRequestMsg(
      queryOf(spLogin.buildAuthnRequestMsg().responseUrl)
    );
    idpLogin.validateRequestMsg();
    idpLogin.buildAssertion();
    idpLogin.setNameId("user@example.com", NameIdFormat.EMAIL);
    spLogin.processResponseMsg(
      idpLogin.buildResponseMsg().responseBody as string
    );
    spLogin.acceptSso();
    expect(spLogin.nameId).toBe("user@example.com");
  });

  test("the SP rejects a modified response", () => {
    const { idp, sp } = createFederation();
    const spLogin = new Login(sp);
    spLogin.initAuthnRequest(IDP);
    const idpLogin = new Login(idp);
    idpLogin.processAuthnRequestMsg(
      queryOf(spLogin.buildAuthnRequestMsg().responseUrl)
    );
    idpLogin.validateRequestMsg();
    idpLogin.setNameId("user@example.com");
    idpLogin.buildAssertion();
    const xml = Buffer.from(
      idpLogin.buildResponseMsg().responseBody as string,
      "base64"
    ).toString();
    expect(xml).toContain("user@example.com");

    const forged = xml.replace("user@example.com", "root@example.com");
    expect(() =>
      spLogin.processResponseMsg(Buffer.from(forged).toString("base64"))
    ).toThrow(/Lasso error/);
  });

  // A provider which is both IdP and SP gets the role we need
  test("SSO with metadata describing both roles", () => {
    const descriptor = (xml: string, role: string): string =>
      (xml.match(new RegExp(`<${role}[\\s\\S]*</${role}>`)) as string[])[0];
    const idpXml = fixture("idp-metadata.xml");
    const spXml = fixture("sp-metadata.xml");
    const end = "</EntityDescriptor>";
    const idpBoth = idpXml.replace(
      end,
      descriptor(spXml, "SPSSODescriptor") + end
    );
    const spBoth = spXml.replace(
      end,
      descriptor(idpXml, "IDPSSODescriptor") + end
    );

    const idp = Server.fromBuffers(
      idpXml,
      fixture("idp-key.pem"),
      fixture("idp-cert.pem")
    );
    const sp = Server.fromBuffers(
      spXml,
      fixture("sp-key.pem"),
      fixture("sp-cert.pem")
    );
    idp.addProviderFromBuffer(SP, spBoth);
    sp.addProviderFromBuffer(IDP, idpBoth);
    expect(sso(idp, sp).spLogin.nameId).toBe("user@example.com");
  });

  describe.each([
    ["HTTP-Redirect", HttpMethod.REDIRECT],
    ["HTTP-POST", HttpMethod.POST],
    ["SOAP", HttpMethod.SOAP],
  ])("SLO using %s", (_name, method) => {
    // Redirect messages are in the query string, others in the body
    const messageOf = (result: MessageResult): string => {
      expect(result.httpMethod).toBe(method);
      return method === HttpMethod.REDIRECT
        ? queryOf(result.responseUrl)
        : (result.responseBody as string);
    };

    test.each(["SP", "IdP"])("started by the %s", (initiator) => {
      const { idp, sp } = createFederation();
      const { idpLogin, spLogin } = sso(idp, sp);
      const [from, fromLogin, to, toLogin, peer, toPeer] =
        initiator === "SP"
          ? ([sp, spLogin, idp, idpLogin, IDP, SP] as const)
          : ([idp, idpLogin, sp, spLogin, SP, IDP] as const);

      const logout = new Logout(from);
      logout.session = fromLogin.session;
      logout.initRequest(peer, method);
      const request = logout.buildRequestMsg();
      if (method === HttpMethod.SOAP) {
        expect(request.responseBody).toContain("Envelope");
      }

      const peerLogout = new Logout(to);
      peerLogout.processRequestMsg(messageOf(request));
      peerLogout.session = toLogin.session;
      expect(peerLogout.session?.getAssertions(toPeer)).toHaveLength(1);
      peerLogout.validateRequest();
      expect(peerLogout.session?.getAssertions(toPeer) ?? []).toHaveLength(0);
      logout.processResponseMsg(messageOf(peerLogout.buildResponseMsg()));
    });
  });
});
