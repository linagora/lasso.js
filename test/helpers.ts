import * as fs from "fs";
import * as path from "path";
import { Login, NameIdFormat, Server } from "../dist";

export const IDP = "https://idp.example.com";
export const SP = "https://sp.example.com";

export const fixture = (name: string): string =>
  fs.readFileSync(path.join(__dirname, "fixtures", name), "utf-8");

export const queryOf = (url: string): string =>
  url.slice(url.indexOf("?") + 1);

/** Create an IdP and a SP which know each other */
export function createFederation(
  idpMetadata = fixture("idp-metadata.xml"),
  spMetadata = fixture("sp-metadata.xml")
): { idp: Server; sp: Server } {
  const idp = Server.fromBuffers(
    idpMetadata,
    fixture("idp-key.pem"),
    fixture("idp-cert.pem")
  );
  const sp = Server.fromBuffers(
    spMetadata,
    fixture("sp-key.pem"),
    fixture("sp-cert.pem")
  );
  idp.addProviderFromBuffer(SP, spMetadata);
  sp.addProviderFromBuffer(IDP, idpMetadata);
  return { idp, sp };
}

/** SSO started by the SP: HTTP-Redirect request, HTTP-POST response */
export function sso(
  idp: Server,
  sp: Server,
  nameId = "user@example.com"
): { idpLogin: Login; spLogin: Login } {
  const spLogin = new Login(sp);
  spLogin.initAuthnRequest(IDP);
  const request = spLogin.buildAuthnRequestMsg();

  const idpLogin = new Login(idp);
  idpLogin.processAuthnRequestMsg(queryOf(request.responseUrl));
  idpLogin.validateRequestMsg();
  idpLogin.setNameId(nameId, NameIdFormat.EMAIL);
  idpLogin.buildAssertion();
  const response = idpLogin.buildResponseMsg();

  spLogin.processResponseMsg(response.responseBody as string);
  spLogin.acceptSso();
  return { idpLogin, spLogin };
}
