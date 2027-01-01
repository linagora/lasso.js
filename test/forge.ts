import * as crypto from "crypto";
import { fixture, IDP } from "./helpers";

const SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
const DSIG = "http://www.w3.org/2000/09/xmldsig#";
const C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";

export const date = (seconds: number): string =>
  new Date(Date.now() + seconds * 1000).toISOString();

export const conditions = (content: string, end = 300): string =>
  `<saml:Conditions NotBefore="${date(-60)}" NotOnOrAfter="${date(end)}">${content}</saml:Conditions>`;

export const audiences = (...list: string[]): string =>
  `<saml:AudienceRestriction>${list
    .map((audience) => `<saml:Audience>${audience}</saml:Audience>`)
    .join("")}</saml:AudienceRestriction>`;

export const confirmation = (attributes = "", method = "bearer"): string =>
  `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:${method}"><saml:SubjectConfirmationData${attributes}></saml:SubjectConfirmationData></saml:SubjectConfirmation>`;

/**
 * Assertion signed by the IdP of the fixtures, with a content that Lasso can't
 * build. The XML must be written in its canonical form
 */
export function signedAssertion(
  conditionsXml: string,
  confirmationXml = confirmation(),
  nameId = "user"
): string {
  const id = `_${crypto.randomUUID()}`;
  const head = `<saml:Assertion xmlns:saml="${SAML}" ID="${id}" IssueInstant="${date(0)}" Version="2.0"><saml:Issuer>${IDP}</saml:Issuer>`;
  const tail = `<saml:Subject><saml:NameID>${nameId}</saml:NameID>${confirmationXml}</saml:Subject>${conditionsXml}<saml:AuthnStatement AuthnInstant="${date(0)}" SessionIndex="s"><saml:AuthnContext><saml:AuthnContextClassRef>x</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>`;
  const digest = crypto.createHash("sha256").update(head + tail).digest("base64");
  const signedInfo = `<ds:SignedInfo xmlns:ds="${DSIG}"><ds:CanonicalizationMethod Algorithm="${C14N}"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI="#${id}"><ds:Transforms><ds:Transform Algorithm="${DSIG}enveloped-signature"></ds:Transform><ds:Transform Algorithm="${C14N}"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>${digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
  const signature = crypto
    .sign("sha256", Buffer.from(signedInfo), fixture("idp-key.pem"))
    .toString("base64");
  return `${head}<ds:Signature xmlns:ds="${DSIG}">${signedInfo}<ds:SignatureValue>${signature}</ds:SignatureValue></ds:Signature>${tail}`;
}

export const responseWith = (...assertions: string[]): string =>
  Buffer.from(
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r" Version="2.0" IssueInstant="${date(0)}"><saml:Issuer xmlns:saml="${SAML}">${IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${assertions.join("")}</samlp:Response>`
  ).toString("base64");
