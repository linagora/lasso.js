/**
 * HTTP methods for SAML message binding
 * Values are those of Lasso's LassoHttpMethod
 */
export enum HttpMethod {
  NONE = -1,
  GET = 2,
  POST = 3,
  REDIRECT = 4,
  SOAP = 5,
  ARTIFACT_GET = 6,
  ARTIFACT_POST = 7,
}

/**
 * Signature methods for SAML messages
 * Values are those of Lasso's LassoSignatureMethod
 */
export enum SignatureMethod {
  RSA_SHA1 = 1,
  RSA_SHA256 = 4,
  RSA_SHA384 = 6,
  RSA_SHA512 = 8,
}

/**
 * SAML 2.0 Name ID formats
 */
export const NameIdFormat = {
  UNSPECIFIED: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
  EMAIL: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  PERSISTENT: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  TRANSIENT: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
  ENCRYPTED: "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted",
  KERBEROS: "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos",
} as const;

export type NameIdFormatType = (typeof NameIdFormat)[keyof typeof NameIdFormat];

/**
 * SAML 2.0 Authentication context classes
 */
export const AuthnContext = {
  PASSWORD:
    "urn:oasis:names:tc:SAML:2.0:ac:classes:Password",
  PASSWORD_PROTECTED_TRANSPORT:
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
  TLS_CLIENT: "urn:oasis:names:tc:SAML:2.0:ac:classes:TLSClient",
  X509: "urn:oasis:names:tc:SAML:2.0:ac:classes:X509",
  SMARTCARD: "urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard",
  KERBEROS: "urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos",
} as const;

export type AuthnContextType = (typeof AuthnContext)[keyof typeof AuthnContext];

/**
 * Options for adding a provider to the server
 */
export interface ProviderOptions {
  /** Metadata XML as string or Buffer */
  metadata: string | Buffer;
  /** Public key PEM (optional) */
  publicKey?: string | Buffer;
  /** CA certificate PEM (optional) */
  caCert?: string | Buffer;
}

/**
 * Options for creating a server
 */
export interface ServerOptions {
  /** Metadata XML as string or Buffer */
  metadata: string | Buffer;
  /** Private key PEM as string or Buffer */
  privateKey: string | Buffer;
  /** Private key password (optional) */
  privateKeyPassword?: string;
  /** Certificate PEM as string or Buffer */
  certificate: string | Buffer;
}

/**
 * Result from building a SAML message
 */
export interface MessageResult {
  /** URL to redirect/post to */
  responseUrl: string;
  /** Message body (for POST binding) */
  responseBody?: string;
  /** HTTP method used */
  httpMethod: HttpMethod;
  /** RelayState value */
  relayState?: string;
}

/**
 * Provider information returned by Server.getProvider()
 */
export interface ProviderInfo {
  /** Entity ID of the provider */
  entityId: string;
  /** Provider metadata XML (if available) */
  metadata?: string;
}

/**
 * SAML attribute to include in assertion
 */
export interface SamlAttribute {
  /** Attribute name */
  name: string;
  /** Attribute name format (default: basic) */
  nameFormat?: string;
  /** Human-readable name (optional) */
  friendlyName?: string;
  /** Attribute values */
  values: string[];
}

/**
 * Options of an AuthnRequest
 */
export interface AuthnRequestOptions {
  /** Ask the IdP to authenticate the user again */
  forceAuthn?: boolean;
  /** Forbid any interaction with the user */
  isPassive?: boolean;
  /** Format of the NameID to return */
  nameIdFormat?: string;
  /** Required authentication context class */
  authnContext?: string;
}
