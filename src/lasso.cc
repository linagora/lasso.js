#include <napi.h>
#include <cstring>
#include <string>

// Include libxml2 headers before lasso.h to avoid extern "C" template conflict
// The lasso headers use extern "C" which conflicts with C++ templates in ICU
// headers that libxml2 may include
#include <libxml/tree.h>
#include <libxml/parser.h>

// Now include lasso - its extern "C" won't re-include the problematic headers
#include <lasso/lasso.h>
#include <lasso/xml/ecp/ecp_relaystate.h>
#include <lasso/xml/ecp/ecp_request.h>
#include <lasso/xml/ecp/ecp_response.h>
#include <lasso/xml/paos_request.h>
#include <lasso/xml/paos_response.h>
#include <lasso/xml/saml-2.0/samlp2_logout_request.h>
#include <lasso/xml/saml-2.0/samlp2_manage_name_id_request.h>
#include "utils.h"
#include "server.h"
#include "login.h"
#include "logout.h"
#include "identity.h"
#include "session.h"

namespace lasso_js {

/**
 * Environment cleanup hook - called before V8 shuts down
 * This ensures lasso is properly shut down before destructors run
 */
static void EnvironmentCleanupHook(void* /*arg*/) {
  if (IsLassoInitialized()) {
    lasso_shutdown();
    SetLassoInitialized(false);
  }
}

/**
 * Configure libxml2 security settings to prevent XXE attacks
 * This should be called before any XML parsing
 */
static void ConfigureXmlSecurity() {
  // Disable external entity loading to prevent XXE attacks
  // This affects the default parser settings
  xmlSubstituteEntitiesDefault(0);  // Don't substitute entities
  xmlLoadExtDtdDefaultValue = 0;    // Don't load external DTDs

  // Note: Lasso library may have its own security configuration
  // but these settings provide additional defense-in-depth
}

/**
 * Workaround: some Lasso classes call abort() when they read an XML node which
 * lacks a mandatory element. Any of them can be read from any message, before
 * the signature check: a remote user was able to kill the process.
 *
 * Replace the init_from_xml method of these classes to return an error instead.
 */

// Same as the original method, without abort(). It must read the node only
// once: nested requests would take an exponential time
static int LogoutRequestInitFromXml(LassoNode* node, xmlNode* xmlnode) {
  LassoNodeClass* parent = LASSO_NODE_CLASS(
    g_type_class_peek(g_type_parent(LASSO_TYPE_SAMLP2_LOGOUT_REQUEST)));
  int rc = parent->init_from_xml(node, xmlnode);
  if (rc != 0) {
    return rc;
  }

  LassoSamlp2LogoutRequest* request = LASSO_SAMLP2_LOGOUT_REQUEST(node);
  int ids = (request->BaseID != nullptr) + (request->NameID != nullptr) +
            (request->EncryptedID != nullptr);
  if (ids != 1) {
    return 1;
  }

  GList* sessionIndexes = nullptr;
  for (xmlNode* child = xmlnode->children; child; child = child->next) {
    if (child->type == XML_ELEMENT_NODE && child->ns && child->ns->href &&
        strcmp(reinterpret_cast<const char*>(child->name), "SessionIndex") == 0 &&
        strcmp(reinterpret_cast<const char*>(child->ns->href),
               LASSO_SAML2_PROTOCOL_HREF) == 0) {
      xmlChar* content = xmlNodeGetContent(child);
      if (content) {
        sessionIndexes = g_list_append(
          sessionIndexes, g_strdup(reinterpret_cast<const char*>(content)));
        xmlFree(content);
      }
    }
  }
  lasso_samlp2_logout_request_set_session_indexes(request, sessionIndexes);
  g_list_free_full(sessionIndexes, g_free);

  return 0;
}

// For the classes of the profiles that lasso.js doesn't provide
static int RefuseXml(LassoNode* /*node*/, xmlNode* /*xmlnode*/) {
  return 1;
}

static void InstallAbortWorkaround() {
  // References are kept: these classes must not be unloaded
  LASSO_NODE_CLASS(g_type_class_ref(LASSO_TYPE_SAMLP2_LOGOUT_REQUEST))
    ->init_from_xml = LogoutRequestInitFromXml;

  const GType refused[] = {
    lasso_samlp2_manage_name_id_request_get_type(),
    lasso_ecp_request_get_type(),
    lasso_ecp_response_get_type(),
    lasso_ecp_relay_state_get_type(),
    lasso_paos_request_get_type(),
    lasso_paos_response_get_type(),
  };
  for (GType type : refused) {
    LASSO_NODE_CLASS(g_type_class_ref(type))->init_from_xml = RefuseXml;
  }
}

/**
 * Initialize Lasso library
 * Must be called before any other Lasso function
 */
Napi::Value Init(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (IsLassoInitialized()) {
    return Napi::Boolean::New(env, true);
  }

  // Security: Configure libxml2 to prevent XXE attacks
  ConfigureXmlSecurity();

  int rc = lasso_init();
  if (rc != 0) {
    throw LassoError(env, rc, "lasso_init");
  }
  InstallAbortWorkaround();

  // Register cleanup hook to shut down lasso before V8 terminates
  napi_add_env_cleanup_hook(env, EnvironmentCleanupHook, nullptr);

  SetLassoInitialized(true);
  return Napi::Boolean::New(env, true);
}

/**
 * Shutdown Lasso library
 * Should be called when done using Lasso
 */
Napi::Value Shutdown(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (!IsLassoInitialized()) {
    return Napi::Boolean::New(env, true);
  }

  int rc = lasso_shutdown();
  if (rc != 0) {
    throw LassoError(env, rc, "lasso_shutdown");
  }

  SetLassoInitialized(false);
  return Napi::Boolean::New(env, true);
}

/**
 * Check Lasso library version
 * @returns {string} Lasso version string
 * Note: This returns the version the binding was compiled against
 * (LASSO_JS_VERSION, set by binding.gyp from `pkg-config --modversion lasso`),
 * not the version of the library loaded at runtime.
 */
Napi::Value CheckVersion(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

#ifdef LASSO_JS_VERSION
  return Napi::String::New(env, LASSO_JS_VERSION);
#else
  return Napi::String::New(env, "unknown");
#endif
}

/**
 * Check if Lasso is initialized
 * @returns {boolean} true if initialized
 */
Napi::Value IsInitialized(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();
  return Napi::Boolean::New(env, IsLassoInitialized());
}

/**
 * Module initialization
 */
Napi::Object InitModule(Napi::Env env, Napi::Object exports) {
  // Core functions
  exports.Set("init", Napi::Function::New(env, Init));
  exports.Set("shutdown", Napi::Function::New(env, Shutdown));
  exports.Set("checkVersion", Napi::Function::New(env, CheckVersion));
  exports.Set("isInitialized", Napi::Function::New(env, IsInitialized));

  // Classes
  Server::Init(env, exports);
  Login::Init(env, exports);
  Logout::Init(env, exports);
  Identity::Init(env, exports);
  Session::Init(env, exports);

  // Constants - HTTP methods
  Napi::Object httpMethod = Napi::Object::New(env);
  httpMethod.Set("NONE", Napi::Number::New(env, LASSO_HTTP_METHOD_NONE));
  httpMethod.Set("GET", Napi::Number::New(env, LASSO_HTTP_METHOD_GET));
  httpMethod.Set("POST", Napi::Number::New(env, LASSO_HTTP_METHOD_POST));
  httpMethod.Set("REDIRECT", Napi::Number::New(env, LASSO_HTTP_METHOD_REDIRECT));
  httpMethod.Set("SOAP", Napi::Number::New(env, LASSO_HTTP_METHOD_SOAP));
  httpMethod.Set("ARTIFACT_GET", Napi::Number::New(env, LASSO_HTTP_METHOD_ARTIFACT_GET));
  httpMethod.Set("ARTIFACT_POST", Napi::Number::New(env, LASSO_HTTP_METHOD_ARTIFACT_POST));
  exports.Set("HttpMethod", httpMethod);

  // Constants - Signature methods
  Napi::Object signatureMethod = Napi::Object::New(env);
  signatureMethod.Set("RSA_SHA1", Napi::Number::New(env, LASSO_SIGNATURE_METHOD_RSA_SHA1));
  signatureMethod.Set("RSA_SHA256", Napi::Number::New(env, LASSO_SIGNATURE_METHOD_RSA_SHA256));
  signatureMethod.Set("RSA_SHA384", Napi::Number::New(env, LASSO_SIGNATURE_METHOD_RSA_SHA384));
  signatureMethod.Set("RSA_SHA512", Napi::Number::New(env, LASSO_SIGNATURE_METHOD_RSA_SHA512));
  exports.Set("SignatureMethod", signatureMethod);

  // Constants - Name ID formats
  Napi::Object nameIdFormat = Napi::Object::New(env);
  nameIdFormat.Set("UNSPECIFIED", Napi::String::New(env, LASSO_SAML2_NAME_IDENTIFIER_FORMAT_UNSPECIFIED));
  nameIdFormat.Set("EMAIL", Napi::String::New(env, LASSO_SAML2_NAME_IDENTIFIER_FORMAT_EMAIL));
  nameIdFormat.Set("PERSISTENT", Napi::String::New(env, LASSO_SAML2_NAME_IDENTIFIER_FORMAT_PERSISTENT));
  nameIdFormat.Set("TRANSIENT", Napi::String::New(env, LASSO_SAML2_NAME_IDENTIFIER_FORMAT_TRANSIENT));
  nameIdFormat.Set("ENCRYPTED", Napi::String::New(env, LASSO_SAML2_NAME_IDENTIFIER_FORMAT_ENCRYPTED));
  nameIdFormat.Set("KERBEROS", Napi::String::New(env, LASSO_SAML2_NAME_IDENTIFIER_FORMAT_KERBEROS));
  exports.Set("NameIdFormat", nameIdFormat);

  return exports;
}

NODE_API_MODULE(lasso, InitModule)

} // namespace lasso_js
