#include "login.h"
#include <cstring>
#include <ctime>
#include <lasso/xml/misc_text_node.h>
#include <lasso/xml/saml-2.0/saml2_attribute.h>
#include <lasso/xml/saml-2.0/saml2_attribute_statement.h>
#include <lasso/xml/saml-2.0/saml2_attribute_value.h>
#include <lasso/xml/saml-2.0/saml2_authn_statement.h>
#include <lasso/xml/saml-2.0/samlp2_authn_request.h>
#include <lasso/xml/saml-2.0/samlp2_response.h>
#include "identity.h"
#include "session.h"
#include "utils.h"

namespace lasso_js {

// Clock difference accepted between providers, in seconds
static const int CLOCK_SKEW = 60;

// Validity of the assertions built by this IdP, in seconds
static const int DEFAULT_ASSERTION_LIFETIME = 300;
static const int MAX_ASSERTION_LIFETIME = 366 * 24 * 3600;

static std::string FormatDate(time_t date) {
  struct tm tm;
  char buffer[32];
  gmtime_r(&date, &tm);
  strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tm);
  return buffer;
}

// Parse a SAML date, always in UTC: 2027-01-01T12:00:00[.000]Z. Returns -1 if invalid
static time_t ParseDate(const char* date) {
  struct tm tm = {};
  const char* end = strptime(date, "%Y-%m-%dT%H:%M:%S", &tm);
  if (!end) {
    return -1;
  }
  if (*end == '.') {
    do { end++; } while (*end >= '0' && *end <= '9');
  }
  if (strcmp(end, "Z") != 0) {
    return -1;
  }
  return timegm(&tm);
}

Napi::FunctionReference Login::constructor;

Napi::Object Login::Init(Napi::Env env, Napi::Object exports) {
  Napi::Function func = DefineClass(env, "Login", {
    // IdP methods
    InstanceMethod("processAuthnRequestMsg", &Login::ProcessAuthnRequestMsg),
    InstanceMethod("validateRequestMsg", &Login::ValidateRequestMsg),
    InstanceMethod("buildAssertion", &Login::BuildAssertion),
    InstanceMethod("buildResponseMsg", &Login::BuildResponseMsg),

    // SP methods
    InstanceMethod("initAuthnRequest", &Login::InitAuthnRequest),
    InstanceMethod("buildAuthnRequestMsg", &Login::BuildAuthnRequestMsg),
    InstanceMethod("processResponseMsg", &Login::ProcessResponseMsg),
    InstanceMethod("acceptSso", &Login::AcceptSso),

    // Common methods
    InstanceMethod("setAuthnRequestOptions", &Login::SetAuthnRequestOptions),

    // Common methods
    InstanceMethod("dump", &Login::Dump),
    InstanceMethod("setNameId", &Login::SetNameId),
    InstanceMethod("setAttributes", &Login::SetAttributes),

    // Getters/Setters
    InstanceAccessor("identity", &Login::GetIdentity, &Login::SetIdentity),
    InstanceAccessor("session", &Login::GetSession, &Login::SetSession),
    InstanceAccessor("remoteProviderId", &Login::GetRemoteProviderId, nullptr),
    InstanceAccessor("nameId", &Login::GetNameId, nullptr),
    InstanceAccessor("attributes", &Login::GetAttributes, nullptr),
    InstanceAccessor("sessionIndex", &Login::GetSessionIndex, nullptr),
    InstanceAccessor("nameIdFormat", &Login::GetNameIdFormat, nullptr),
    InstanceAccessor("relayState", &Login::GetRelayState, &Login::SetRelayState),
    InstanceAccessor("msgUrl", &Login::GetMsgUrl, nullptr),
    InstanceAccessor("msgBody", &Login::GetMsgBody, nullptr),
  });

  constructor = Napi::Persistent(func);
  constructor.SuppressDestruct();

  exports.Set("Login", func);
  return exports;
}

Login::Login(const Napi::CallbackInfo& info)
    : Napi::ObjectWrap<Login>(info), login_(nullptr) {
  Napi::Env env = info.Env();

  if (info.Length() < 1) {
    throw Napi::TypeError::New(env, "Expected Server as first argument");
  }

  // Check if argument is a Server instance
  Napi::Object serverObj = info[0].As<Napi::Object>();
  Server* server = Napi::ObjectWrap<Server>::Unwrap(serverObj);
  if (!server || !server->GetServer()) {
    throw Napi::TypeError::New(env, "Invalid Server object");
  }

  // Keep reference to server to prevent GC
  server_ref_ = Napi::Persistent(serverObj);
  // Prevent the reference destructor from throwing during V8 shutdown
  server_ref_.SuppressDestruct();

  if (info.Length() > 1 && info[1].IsString()) {
    std::string dump = info[1].As<Napi::String>().Utf8Value();
    login_ = lasso_login_new_from_dump(server->GetServer(), dump.c_str());
    if (!login_) {
      throw Napi::Error::New(env, "Failed to restore Lasso login from dump");
    }
    return;
  }

  login_ = lasso_login_new(server->GetServer());
  if (!login_) {
    throw Napi::Error::New(env, "Failed to create Lasso login");
  }
}

Login::~Login() {
  // Only cleanup if lasso is still initialized
  // During V8 shutdown, lasso may already be shut down
  if (login_ && IsLassoInitialized()) {
    g_object_unref(login_);
  }
  login_ = nullptr;
  // Note: Don't call server_ref_.Reset() here.
  // Calling Reset() during V8 shutdown can throw Napi::Error,
  // and throwing from a destructor calls std::terminate().
  // The Napi::Reference destructor handles cleanup safely.
}

// ===== IdP Methods =====

/**
 * Process an incoming AuthnRequest (IdP)
 * @param message - The SAML AuthnRequest (base64 or URL-encoded)
 * @param method - HTTP method (GET=redirect, POST=form)
 */
Napi::Value Login::ProcessAuthnRequestMsg(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (info.Length() < 1 || !info[0].IsString()) {
    throw Napi::TypeError::New(env, "Expected message string as first argument");
  }

  std::string message = info[0].As<Napi::String>().Utf8Value();
  LassoHttpMethod method = LASSO_HTTP_METHOD_REDIRECT;

  if (info.Length() > 1 && info[1].IsNumber()) {
    method = static_cast<LassoHttpMethod>(info[1].As<Napi::Number>().Int32Value());
  }

  // Forget the user of a previous request
  name_id_set_ = false;
  attributes_set_ = false;
  attributes_.clear();
  assertion_built_ = false;

  int rc = lasso_login_process_authn_request_msg(login_, message.c_str());
  ThrowIfError(env, rc, "lasso_login_process_authn_request_msg");

  return env.Undefined();
}

/**
 * Validate the AuthnRequest (IdP)
 */
Napi::Value Login::ValidateRequestMsg(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  int rc = lasso_login_validate_request_msg(
    login_,
    TRUE,  // authentication_result
    FALSE  // is_consent_obtained
  );
  ThrowIfError(env, rc, "lasso_login_validate_request_msg");

  return env.Undefined();
}

/**
 * Build a SAML assertion for the authenticated user (IdP)
 * @param authenticationMethod - e.g., "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"
 * @param authenticationInstant - When authentication occurred (default: now)
 * @param lifetime - Validity of the assertion in seconds (default: 300)
 */
Napi::Value Login::BuildAssertion(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  std::string authMethod = LASSO_SAML2_AUTHN_CONTEXT_PASSWORD;
  if (info.Length() > 0 && info[0].IsString()) {
    authMethod = info[0].As<Napi::String>().Utf8Value();
  }

  time_t now = time(nullptr);

  std::string authInstant = FormatDate(now);
  if (info.Length() > 1 && info[1].IsString()) {
    authInstant = info[1].As<Napi::String>().Utf8Value();
  }

  int64_t lifetime = DEFAULT_ASSERTION_LIFETIME;
  if (info.Length() > 2 && info[2].IsNumber()) {
    lifetime = info[2].As<Napi::Number>().Int64Value();
    if (lifetime <= 0 || lifetime > MAX_ASSERTION_LIFETIME) {
      throw Napi::RangeError::New(env, "Invalid assertion lifetime");
    }
  }

  int rc = lasso_login_build_assertion(
    login_,
    authMethod.c_str(),
    authInstant.c_str(),
    nullptr, // reauthenticateOnOrAfter
    FormatDate(now - CLOCK_SKEW).c_str(),
    FormatDate(now + lifetime).c_str()
  );
  ThrowIfError(env, rc, "lasso_login_build_assertion");
  assertion_built_ = true;
  ApplyNameId();
  ApplyAttributes();

  return env.Undefined();
}

/**
 * lasso_login_build_assertion() ignores the NameID of the profile: it generates
 * a transient one or leaves the content empty, to be filled by the caller.
 */
void Login::ApplyNameId() {
  if (!name_id_set_ || !assertion_built_) {
    return;
  }

  LassoSaml2Assertion* assertion = GetAssertion();
  if (!assertion) {
    return;
  }

  // NameID is missing when it has been encrypted
  if (assertion->Subject && assertion->Subject->NameID) {
    g_object_unref(assertion->Subject->NameID);
    assertion->Subject->NameID =
      LASSO_SAML2_NAME_ID(g_object_ref(LASSO_PROFILE(login_)->nameIdentifier));
  }
  g_object_unref(assertion);
}

/**
 * Build the SAML Response message (IdP)
 * @returns {{ responseUrl: string, responseBody?: string, httpMethod: number }}
 */
Napi::Value Login::BuildResponseMsg(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  // Not lasso_login_build_response_msg(), which answers to an ArtifactResolve
  int rc = lasso_login_build_authn_response_msg(login_);
  ThrowIfError(env, rc, "lasso_login_build_authn_response_msg");

  Napi::Object result = Napi::Object::New(env);

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (profile->msg_url) {
    result.Set("responseUrl", Napi::String::New(env, profile->msg_url));
  }
  if (profile->msg_body) {
    result.Set("responseBody", Napi::String::New(env, profile->msg_body));
  }
  result.Set("httpMethod", Napi::Number::New(env, profile->http_request_method));

  if (profile->msg_relayState) {
    result.Set("relayState", Napi::String::New(env, profile->msg_relayState));
  }

  return result;
}

// ===== SP Methods =====

/**
 * Initialize an AuthnRequest (SP)
 * @param providerId - Target IdP entity ID (optional)
 * @param method - HTTP method to use
 */
Napi::Value Login::InitAuthnRequest(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  const char* providerId = nullptr;
  std::string providerIdStr;
  if (info.Length() > 0 && info[0].IsString()) {
    providerIdStr = info[0].As<Napi::String>().Utf8Value();
    providerId = providerIdStr.c_str();
  }

  LassoHttpMethod method = LASSO_HTTP_METHOD_REDIRECT;
  if (info.Length() > 1 && info[1].IsNumber()) {
    method = static_cast<LassoHttpMethod>(info[1].As<Napi::Number>().Int32Value());
  }

  int rc = lasso_login_init_authn_request(login_, providerId, method);
  ThrowIfError(env, rc, "lasso_login_init_authn_request");

  return env.Undefined();
}

/**
 * Set options of the AuthnRequest (SP), between initAuthnRequest() and
 * buildAuthnRequestMsg()
 * @param options - { forceAuthn?, isPassive?, nameIdFormat?, authnContext? }
 */
Napi::Value Login::SetAuthnRequestOptions(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (info.Length() < 1 || !info[0].IsObject()) {
    throw Napi::TypeError::New(env, "Expected an options object");
  }
  LassoNode* node = LASSO_PROFILE(login_)->request;
  if (!node || !LASSO_IS_SAMLP2_AUTHN_REQUEST(node)) {
    throw Napi::Error::New(env, "initAuthnRequest() must be called first");
  }

  LassoSamlp2AuthnRequest* request = LASSO_SAMLP2_AUTHN_REQUEST(node);
  Napi::Object options = info[0].As<Napi::Object>();
  Napi::Value forceAuthn = options.Get("forceAuthn");
  Napi::Value isPassive = options.Get("isPassive");
  Napi::Value nameIdFormat = options.Get("nameIdFormat");
  Napi::Value authnContext = options.Get("authnContext");

  if (forceAuthn.IsBoolean()) {
    request->ForceAuthn = forceAuthn.As<Napi::Boolean>().Value();
  }
  if (isPassive.IsBoolean()) {
    request->IsPassive = isPassive.As<Napi::Boolean>().Value();
  }
  if (nameIdFormat.IsString() && request->NameIDPolicy) {
    std::string format = nameIdFormat.As<Napi::String>().Utf8Value();
    g_free(request->NameIDPolicy->Format);
    request->NameIDPolicy->Format = g_strdup(format.c_str());
  }
  if (authnContext.IsString()) {
    std::string classRef = authnContext.As<Napi::String>().Utf8Value();
    LassoSamlp2RequestedAuthnContext* context =
      LASSO_SAMLP2_REQUESTED_AUTHN_CONTEXT(lasso_samlp2_requested_authn_context_new());
    context->AuthnContextClassRef =
      g_list_append(nullptr, g_strdup(classRef.c_str()));
    if (request->RequestedAuthnContext) {
      g_object_unref(request->RequestedAuthnContext);
    }
    request->RequestedAuthnContext = context;
  }

  return env.Undefined();
}

/**
 * Build the AuthnRequest message (SP)
 * @returns {{ responseUrl: string, responseBody?: string, httpMethod: number }}
 */
Napi::Value Login::BuildAuthnRequestMsg(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  int rc = lasso_login_build_authn_request_msg(login_);
  ThrowIfError(env, rc, "lasso_login_build_authn_request_msg");

  Napi::Object result = Napi::Object::New(env);

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (profile->msg_url) {
    result.Set("responseUrl", Napi::String::New(env, profile->msg_url));
  }
  if (profile->msg_body) {
    result.Set("responseBody", Napi::String::New(env, profile->msg_body));
  }
  result.Set("httpMethod", Napi::Number::New(env, profile->http_request_method));

  return result;
}

/**
 * Process a SAML Response (SP)
 * @param message - The SAML Response
 */
Napi::Value Login::ProcessResponseMsg(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (info.Length() < 1 || !info[0].IsString()) {
    throw Napi::TypeError::New(env, "Expected message string as first argument");
  }

  std::string message = info[0].As<Napi::String>().Utf8Value();

  response_valid_ = false;

  gchar* msg = g_strdup(message.c_str());
  // Not lasso_login_process_response_msg(), which expects an ArtifactResponse
  int rc = lasso_login_process_authn_response_msg(login_, msg);
  g_free(msg);
  ThrowIfError(env, rc, "lasso_login_process_authn_response_msg");
  CheckConditions(env);
  response_valid_ = true;

  return env.Undefined();
}

static bool IsSamlElement(const xmlNode* node, const char* name) {
  return node->type == XML_ELEMENT_NODE && node->ns && node->ns->href &&
    strcmp(reinterpret_cast<const char*>(node->ns->href),
           LASSO_SAML2_ASSERTION_HREF) == 0 &&
    strcmp(reinterpret_cast<const char*>(node->name), name) == 0;
}

static bool GetAttribute(xmlNode* node, const char* name, std::string& value) {
  xmlChar* content = xmlGetNoNsProp(node, BAD_CAST name);
  if (!content) {
    return false;
  }
  value = reinterpret_cast<const char*>(content);
  xmlFree(content);
  return true;
}

// Check NotBefore and NotOnOrAfter, if they exist
static bool IsInTime(xmlNode* node, time_t now) {
  std::string value;
  if (GetAttribute(node, "NotBefore", value)) {
    time_t start = ParseDate(value.c_str());
    if (start == -1 || now < start - CLOCK_SKEW) {
      return false;
    }
  }
  if (GetAttribute(node, "NotOnOrAfter", value)) {
    time_t end = ParseDate(value.c_str());
    if (end == -1 || now >= end + CLOCK_SKEW) {
      return false;
    }
  }
  return true;
}

static bool HasAudience(const xmlNode* restriction, const char* entityId) {
  for (xmlNode* node = restriction->children; node; node = node->next) {
    if (IsSamlElement(node, "Audience")) {
      xmlChar* content = xmlNodeGetContent(node);
      // Some IdPs indent their messages
      gchar* audience = g_strstrip(g_strdup(reinterpret_cast<const char*>(content)));
      bool found = g_strcmp0(audience, entityId) == 0;
      g_free(audience);
      xmlFree(content);
      if (found) {
        return true;
      }
    }
  }
  return false;
}

// Is this URL one of the AssertionConsumerService of this SP?
static bool IsConsumerUrl(LassoProvider* provider, const std::string& url) {
  static const char PREFIX[] = "AssertionConsumerService ";
  bool found = false;
  GList* keys = lasso_provider_get_metadata_keys_for_role(provider, LASSO_PROVIDER_ROLE_SP);
  for (GList* k = keys; k && !found; k = k->next) {
    const char* key = static_cast<const char*>(k->data);
    if (!g_str_has_prefix(key, PREFIX)) {
      continue;
    }
    // This list belongs to the provider
    for (GList* v = lasso_provider_get_metadata_list_for_role(
           provider, LASSO_PROVIDER_ROLE_SP, key); v; v = v->next) {
      if (url == static_cast<const char*>(v->data)) {
        found = true;
      }
    }
  }
  g_list_free_full(keys, g_free);
  return found;
}

/**
 * Lasso checks signatures, issuer and InResponseTo, but lets the caller check
 * that the assertion is still valid and intended for this SP.
 *
 * This reads the XML and not the Lasso objects: Lasso silently ignores the
 * elements that it doesn't understand, such as an AudienceRestriction with
 * several audiences. Anything unknown must be refused here.
 */
void Login::CheckConditions(Napi::Env env) {
  LassoProfile* profile = LASSO_PROFILE(login_);
  LassoProvider* provider = LASSO_PROVIDER(profile->server);
  time_t now = time(nullptr);

  // Lasso reads the user in the last one, but keeps the first one in session
  GList* assertions = LASSO_SAMLP2_RESPONSE(profile->response)->Assertion;
  if (!assertions || assertions->next) {
    throw Napi::Error::New(env, "The response must contain one assertion");
  }
  xmlNode* assertion = lasso_node_get_original_xmlnode(LASSO_NODE(assertions->data));
  if (!assertion) {
    throw Napi::Error::New(env, "Unable to check the conditions of the assertion");
  }

  bool restricted = false;
  bool confirmed = false;

  for (xmlNode* node = assertion->children; node; node = node->next) {
    if (IsSamlElement(node, "Conditions")) {
      if (!IsInTime(node, now)) {
        throw Napi::Error::New(env, "The assertion is expired or not yet valid");
      }
      for (xmlNode* condition = node->children; condition; condition = condition->next) {
        if (condition->type != XML_ELEMENT_NODE ||
            IsSamlElement(condition, "OneTimeUse") ||
            IsSamlElement(condition, "ProxyRestriction")) {
          continue;
        }
        if (!IsSamlElement(condition, "AudienceRestriction")) {
          throw Napi::Error::New(env, "The assertion has an unknown condition");
        }
        // All the restrictions must be satisfied
        if (!HasAudience(condition, provider->ProviderID)) {
          throw Napi::Error::New(env, "The assertion is intended for another audience");
        }
        restricted = true;
      }
    } else if (IsSamlElement(node, "Subject")) {
      for (xmlNode* item = node->children; item; item = item->next) {
        std::string method;
        if (!IsSamlElement(item, "SubjectConfirmation") ||
            !GetAttribute(item, "Method", method) ||
            method != LASSO_SAML2_CONFIRMATION_METHOD_BEARER) {
          continue;
        }
        for (xmlNode* data = item->children; data; data = data->next) {
          std::string recipient;
          if (IsSamlElement(data, "SubjectConfirmationData") && IsInTime(data, now) &&
              (!GetAttribute(data, "Recipient", recipient) ||
               IsConsumerUrl(provider, recipient))) {
            confirmed = true;
          }
        }
      }
    }
  }

  if (!restricted) {
    throw Napi::Error::New(env, "The assertion has no audience");
  }
  if (!confirmed) {
    throw Napi::Error::New(env, "The assertion has no valid bearer confirmation for this provider");
  }
}

/**
 * Accept the SSO (SP)
 */
Napi::Value Login::AcceptSso(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (!response_valid_) {
    throw Napi::Error::New(env, "No valid response to accept");
  }

  int rc = lasso_login_accept_sso(login_);
  ThrowIfError(env, rc, "lasso_login_accept_sso");

  return env.Undefined();
}

// ===== Common Methods =====

/**
 * Set the NameID for the assertion (IdP)
 * @param nameId - The name identifier value
 * @param format - The name ID format (optional)
 */
Napi::Value Login::SetNameId(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (info.Length() < 1 || !info[0].IsString()) {
    throw Napi::TypeError::New(env, "Expected nameId string as first argument");
  }

  std::string nameId = info[0].As<Napi::String>().Utf8Value();
  std::string format = LASSO_SAML2_NAME_IDENTIFIER_FORMAT_UNSPECIFIED;

  if (info.Length() > 1 && info[1].IsString()) {
    format = info[1].As<Napi::String>().Utf8Value();
  }

  // Create SAML2 NameID
  gchar* nameIdStr = g_strdup(nameId.c_str());
  LassoSaml2NameID* nameIdObj = LASSO_SAML2_NAME_ID(lasso_saml2_name_id_new_with_string(nameIdStr));
  g_free(nameIdStr);
  if (!nameIdObj) {
    throw Napi::Error::New(env, "Failed to create NameID");
  }

  nameIdObj->Format = g_strdup(format.c_str());

  // Set on the profile
  LassoProfile* profile = LASSO_PROFILE(login_);
  if (profile->nameIdentifier) {
    g_object_unref(profile->nameIdentifier);
  }
  profile->nameIdentifier = LASSO_NODE(nameIdObj);
  name_id_set_ = true;
  ApplyNameId();

  return env.Undefined();
}

/**
 * Set user attributes in the assertion (IdP)
 * @param attributes - Array of { name, nameFormat?, values: string[] }
 */
Napi::Value Login::SetAttributes(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (info.Length() < 1 || !info[0].IsArray()) {
    throw Napi::TypeError::New(env, "Expected array of attributes");
  }

  auto optionalString = [](const Napi::Object& object, const char* key) -> std::string {
    Napi::Value value = object.Get(key);
    return value.IsString() ? value.As<Napi::String>().Utf8Value() : std::string();
  };

  Napi::Array array = info[0].As<Napi::Array>();
  std::vector<Attribute> attributes;
  for (uint32_t i = 0; i < array.Length(); i++) {
    Napi::Value item = array.Get(i);
    if (!item.IsObject()) {
      throw Napi::TypeError::New(env, "An attribute must be an object");
    }
    Napi::Object object = item.As<Napi::Object>();
    Napi::Value values = object.Get("values");

    Attribute attribute;
    attribute.name = optionalString(object, "name");
    if (attribute.name.empty() || !values.IsArray()) {
      throw Napi::TypeError::New(env, "An attribute needs a name and an array of values");
    }
    attribute.nameFormat = optionalString(object, "nameFormat");
    attribute.friendlyName = optionalString(object, "friendlyName");

    Napi::Array valuesArray = values.As<Napi::Array>();
    for (uint32_t j = 0; j < valuesArray.Length(); j++) {
      Napi::Value value = valuesArray.Get(j);
      if (!value.IsString()) {
        throw Napi::TypeError::New(env, "Attribute values must be strings");
      }
      attribute.values.push_back(value.As<Napi::String>().Utf8Value());
    }
    attributes.push_back(attribute);
  }

  attributes_ = attributes;
  attributes_set_ = true;
  ApplyAttributes();

  return env.Undefined();
}

void Login::ApplyAttributes() {
  if (!attributes_set_ || !assertion_built_) {
    return;
  }

  LassoSaml2Assertion* assertion = GetAssertion();
  if (!assertion) {
    return;
  }

  g_list_free_full(assertion->AttributeStatement, g_object_unref);
  assertion->AttributeStatement = nullptr;

  if (!attributes_.empty()) {
    LassoSaml2AttributeStatement* statement =
      LASSO_SAML2_ATTRIBUTE_STATEMENT(lasso_saml2_attribute_statement_new());
    for (const Attribute& item : attributes_) {
      LassoSaml2Attribute* attribute = LASSO_SAML2_ATTRIBUTE(lasso_saml2_attribute_new());
      attribute->Name = g_strdup(item.name.c_str());
      attribute->NameFormat = g_strdup(item.nameFormat.empty()
        ? LASSO_SAML2_ATTRIBUTE_NAME_FORMAT_BASIC : item.nameFormat.c_str());
      if (!item.friendlyName.empty()) {
        attribute->FriendlyName = g_strdup(item.friendlyName.c_str());
      }
      for (const std::string& content : item.values) {
        LassoMiscTextNode* text = lasso_misc_text_node_new_with_string(content.c_str());
        text->text_child = TRUE;
        LassoSaml2AttributeValue* value =
          LASSO_SAML2_ATTRIBUTE_VALUE(lasso_saml2_attribute_value_new());
        value->any = g_list_append(value->any, text);
        attribute->AttributeValue = g_list_append(attribute->AttributeValue, value);
      }
      statement->Attribute = g_list_append(statement->Attribute, attribute);
    }
    assertion->AttributeStatement = g_list_append(nullptr, statement);
  }

  g_object_unref(assertion);
}

/**
 * Dump this login, to continue it later with `new Login(server, dump)`.
 * A SP needs it to check that a response matches its request.
 */
Napi::Value Login::Dump(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  gchar* dump = lasso_login_dump(login_);
  if (!dump) {
    throw Napi::Error::New(env, "Failed to dump Lasso login");
  }
  Napi::String result = Napi::String::New(env, dump);
  g_free(dump);

  return result;
}

LassoSaml2Assertion* Login::GetAssertion() {
  // lasso_login_get_assertion() doesn't support the lack of assertion
  if (!assertion_built_ && !response_valid_) {
    return nullptr;
  }
  LassoNode* node = lasso_login_get_assertion(login_);
  if (node && !LASSO_IS_SAML2_ASSERTION(node)) {
    g_object_unref(node);
    return nullptr;
  }
  return reinterpret_cast<LassoSaml2Assertion*>(node);
}

// ===== Getters/Setters =====

Napi::Value Login::GetIdentity(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (!profile->identity) {
    return env.Null();
  }

  return Identity::NewInstance(env, profile->identity);
}

void Login::SetIdentity(const Napi::CallbackInfo& info, const Napi::Value& value) {
  if (value.IsNull() || value.IsUndefined()) {
    LassoProfile* profile = LASSO_PROFILE(login_);
    if (profile->identity) {
      lasso_identity_destroy(profile->identity);
      profile->identity = nullptr;
    }
    return;
  }

  Napi::Object identityObj = value.As<Napi::Object>();
  Identity* identity = Napi::ObjectWrap<Identity>::Unwrap(identityObj);
  if (identity && identity->GetIdentity()) {
    lasso_profile_set_identity_from_dump(LASSO_PROFILE(login_),
      lasso_identity_dump(identity->GetIdentity()));
  }
}

Napi::Value Login::GetSession(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (!profile->session) {
    return env.Null();
  }

  return Session::NewInstance(env, profile->session);
}

void Login::SetSession(const Napi::CallbackInfo& info, const Napi::Value& value) {
  if (value.IsNull() || value.IsUndefined()) {
    LassoProfile* profile = LASSO_PROFILE(login_);
    if (profile->session) {
      lasso_session_destroy(profile->session);
      profile->session = nullptr;
    }
    return;
  }

  Napi::Object sessionObj = value.As<Napi::Object>();
  Session* session = Napi::ObjectWrap<Session>::Unwrap(sessionObj);
  if (session && session->GetSession()) {
    lasso_profile_set_session_from_dump(LASSO_PROFILE(login_),
      lasso_session_dump(session->GetSession()));
  }
}

Napi::Value Login::GetRemoteProviderId(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (!profile->remote_providerID) {
    return env.Null();
  }

  return Napi::String::New(env, profile->remote_providerID);
}

Napi::Value Login::GetNameId(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (!profile->nameIdentifier) {
    return env.Null();
  }

  LassoSaml2NameID* nameId = LASSO_SAML2_NAME_ID(profile->nameIdentifier);
  if (!nameId || !nameId->content) {
    return env.Null();
  }

  return Napi::String::New(env, nameId->content);
}

/**
 * Attributes of the assertion: array of { name, nameFormat?, friendlyName?, values }
 */
Napi::Value Login::GetAttributes(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();
  Napi::Array result = Napi::Array::New(env);

  LassoSaml2Assertion* assertion = GetAssertion();
  if (!assertion) {
    return result;
  }

  uint32_t count = 0;
  for (GList* s = assertion->AttributeStatement; s; s = s->next) {
    if (!LASSO_IS_SAML2_ATTRIBUTE_STATEMENT(s->data)) continue;
    for (GList* a = LASSO_SAML2_ATTRIBUTE_STATEMENT(s->data)->Attribute; a; a = a->next) {
      if (!LASSO_IS_SAML2_ATTRIBUTE(a->data)) continue;
      LassoSaml2Attribute* attribute = LASSO_SAML2_ATTRIBUTE(a->data);
      if (!attribute->Name) continue;

      Napi::Array values = Napi::Array::New(env);
      uint32_t valuesCount = 0;
      for (GList* v = attribute->AttributeValue; v; v = v->next) {
        if (!LASSO_IS_SAML2_ATTRIBUTE_VALUE(v->data)) continue;
        std::string content;
        for (GList* n = LASSO_SAML2_ATTRIBUTE_VALUE(v->data)->any; n; n = n->next) {
          const char* text = nullptr;
          if (LASSO_IS_MISC_TEXT_NODE(n->data)) {
            text = LASSO_MISC_TEXT_NODE(n->data)->content;
          } else if (LASSO_IS_SAML2_NAME_ID(n->data)) {
            // For example eduPersonTargetedID
            text = LASSO_SAML2_NAME_ID(n->data)->content;
          }
          if (text) content += text;
        }
        values.Set(valuesCount++, Napi::String::New(env, content));
      }

      Napi::Object object = Napi::Object::New(env);
      object.Set("name", Napi::String::New(env, attribute->Name));
      if (attribute->NameFormat) {
        object.Set("nameFormat", Napi::String::New(env, attribute->NameFormat));
      }
      if (attribute->FriendlyName) {
        object.Set("friendlyName", Napi::String::New(env, attribute->FriendlyName));
      }
      object.Set("values", values);
      result.Set(count++, object);
    }
  }
  g_object_unref(assertion);

  return result;
}

Napi::Value Login::GetSessionIndex(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();
  Napi::Value result = env.Null();

  LassoSaml2Assertion* assertion = GetAssertion();
  if (!assertion) {
    return result;
  }
  for (GList* l = assertion->AuthnStatement; l; l = l->next) {
    if (LASSO_IS_SAML2_AUTHN_STATEMENT(l->data) &&
        LASSO_SAML2_AUTHN_STATEMENT(l->data)->SessionIndex) {
      result = Napi::String::New(env, LASSO_SAML2_AUTHN_STATEMENT(l->data)->SessionIndex);
      break;
    }
  }
  g_object_unref(assertion);

  return result;
}

Napi::Value Login::GetNameIdFormat(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (!profile->nameIdentifier) {
    return env.Null();
  }

  LassoSaml2NameID* nameId = LASSO_SAML2_NAME_ID(profile->nameIdentifier);
  if (!nameId || !nameId->Format) {
    return env.Null();
  }

  return Napi::String::New(env, nameId->Format);
}

Napi::Value Login::GetRelayState(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (!profile->msg_relayState) {
    return env.Null();
  }

  return Napi::String::New(env, profile->msg_relayState);
}

void Login::SetRelayState(const Napi::CallbackInfo& info, const Napi::Value& value) {
  LassoProfile* profile = LASSO_PROFILE(login_);

  if (value.IsNull() || value.IsUndefined()) {
    g_free(profile->msg_relayState);
    profile->msg_relayState = nullptr;
    return;
  }

  std::string relayState = value.As<Napi::String>().Utf8Value();
  g_free(profile->msg_relayState);
  profile->msg_relayState = g_strdup(relayState.c_str());
}

Napi::Value Login::GetMsgUrl(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (!profile->msg_url) {
    return env.Null();
  }

  return Napi::String::New(env, profile->msg_url);
}

Napi::Value Login::GetMsgBody(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  LassoProfile* profile = LASSO_PROFILE(login_);
  if (!profile->msg_body) {
    return env.Null();
  }

  return Napi::String::New(env, profile->msg_body);
}

} // namespace lasso_js
