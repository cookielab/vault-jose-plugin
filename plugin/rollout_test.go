package josejwt_test

import (
	"context"
	"encoding/json"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/hashicorp/vault/sdk/logical"
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
)

// Walks the RSA -> Ed25519 rollout: publish both, switch signing, roll back,
// drop RSA.
var _ = Describe("key rollout", func() {

	var (
		b       logical.Backend
		storage logical.Storage
		// the key set and kid in the URL verifiers read the JWKS from
		verifierSet, verifierKID string
	)

	do := func(op logical.Operation, path string, data map[string]interface{}) *logical.Response {
		resp, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation: op, Path: path, Data: data, Storage: storage,
		})
		Expect(resp, err).ToNot(HaveLogicalError())
		return resp
	}

	writeRole := func(extra map[string]interface{}) (*logical.Response, error) {
		data := map[string]interface{}{"name": "app", "type": "jwt", "key_set": "app", "iss": "test"}
		for k, v := range extra {
			data[k] = v
		}
		return createRole(b, storage, data)
	}

	// issue signs a token through the role and checks it against the key set's
	// JWKS the way an external verifier would.
	issue := func() (string, *jose.JSONWebSignature) {
		resp, err := createToken(b, storage, "app", time.Minute, nil)
		Expect(resp, err).ToNot(HaveLogicalError())
		token := resp.Data["token"].(string)

		raw, err := json.Marshal(do(logical.ReadOperation, "jwks/"+verifierSet+"/"+verifierKID, nil).Data["jwks"])
		Expect(err).ToNot(HaveOccurred())
		var jwks jose.JSONWebKeySet
		Expect(json.Unmarshal(raw, &jwks)).To(Succeed())

		parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.EdDSA, jose.MLDSA65})
		Expect(err).ToNot(HaveOccurred())
		keys := jwks.Key(parsed.Headers[0].KeyID)
		Expect(keys).To(HaveLen(1))
		Expect(parsed.Claims(keys[0], &jwt.Claims{})).To(Succeed())

		sig, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.EdDSA, jose.MLDSA65})
		Expect(err).ToNot(HaveOccurred())
		return token, sig
	}

	valid := func(token string) bool {
		return do(logical.UpdateOperation, "jwt/validate/app", map[string]interface{}{"token": token}).Data["is_valid"].(bool)
	}

	header := func(sig *jose.JSONWebSignature) []string {
		return []string{sig.Signatures[0].Header.Algorithm, sig.Signatures[0].Header.KeyID}
	}

	BeforeEach(func() {
		b, storage = getTestBackend()
		verifierSet, verifierKID = "app", "rsa"
		Expect(createSigningKeyForAlg(b, storage, "app", "rsa", "RS256")).ToNot(HaveLogicalError())
		Expect(writeRole(nil)).ToNot(HaveLogicalError())
	})

	It("rolls from RS256 to EdDSA and back", func() {
		rsaToken, sig := issue()
		Expect(header(sig)).To(Equal([]string{"RS256", "rsa"}))

		By("publishing an Ed25519 key next to the RSA one")
		Expect(createSigningKeyForAlg(b, storage, "app", "ed", "EdDSA")).ToNot(HaveLogicalError())

		perKid := do(logical.ReadOperation, "jwks/app/rsa", nil).Data
		var legacy map[string]interface{}
		Expect(json.Unmarshal(perKid["jwk"].([]byte), &legacy)).To(Succeed())
		Expect(legacy).To(HaveKeyWithValue("kid", "rsa"))
		Expect(perKid["jwks"].(map[string]interface{})["keys"]).To(HaveLen(2))

		raw, _ := json.Marshal(do(logical.ReadOperation, "jwks/app/ed", nil).Data["jwks"])
		Expect(string(raw)).To(ContainSubstring(`"kty":"OKP"`))
		Expect(string(raw)).To(ContainSubstring(`"crv":"Ed25519"`))
		Expect(string(raw)).To(ContainSubstring(`"alg":"EdDSA"`))
		Expect(string(raw)).ToNot(ContainSubstring(`"d":`))

		_, sig = issue()
		Expect(header(sig)).To(Equal([]string{"RS256", "rsa"}))

		By("switching the role to sign with Ed25519")
		Expect(writeRole(map[string]interface{}{"signing_kid": "ed"})).ToNot(HaveLogicalError())
		edToken, sig := issue()
		Expect(header(sig)).To(Equal([]string{"EdDSA", "ed"}))
		Expect(valid(edToken)).To(BeTrue())
		Expect(valid(rsaToken)).To(BeTrue())

		By("rolling back")
		Expect(writeRole(map[string]interface{}{"signing_kid": "rsa"})).ToNot(HaveLogicalError())
		_, sig = issue()
		Expect(header(sig)).To(Equal([]string{"RS256", "rsa"}))

		By("retiring the RSA key from the key set")
		Expect(writeRole(map[string]interface{}{"signing_kid": "ed"})).ToNot(HaveLogicalError())
		do(logical.DeleteOperation, "jwks/app/rsa", nil)
		verifierKID = "ed"
		Expect(do(logical.ReadOperation, "jwks/app/ed", nil).Data["jwks"].(map[string]interface{})["keys"]).To(HaveLen(1))
		_, sig = issue()
		Expect(header(sig)).To(Equal([]string{"EdDSA", "ed"}))
		Expect(valid(rsaToken)).To(BeFalse())
		Expect(valid(edToken)).To(BeTrue())
	})

	It("signs with ML-DSA from its own key set", func() {
		Expect(createSigningKeyForAlg(b, storage, "pq", "ml", "ML-DSA-65")).ToNot(HaveLogicalError())
		Expect(writeRole(map[string]interface{}{"key_set": "pq"})).ToNot(HaveLogicalError())
		verifierSet, verifierKID = "pq", "ml"

		raw, err := json.Marshal(do(logical.ReadOperation, "jwks/pq/ml", nil).Data["jwks"])
		Expect(err).ToNot(HaveOccurred())
		Expect(string(raw)).To(ContainSubstring(`"kty":"AKP"`))
		Expect(string(raw)).ToNot(ContainSubstring(`"priv":`))

		token, sig := issue()
		Expect(header(sig)).To(Equal([]string{"ML-DSA-65", "ml"}))
		Expect(valid(token)).To(BeTrue())
	})

	It("refuses a signing key that is not in the key set", func() {
		Expect(writeRole(map[string]interface{}{"signing_kid": "nope"})).To(HaveLogicalError())
	})

	It("keeps signing_kid when a role update omits it", func() {
		Expect(createSigningKeyForAlg(b, storage, "app", "ed", "EdDSA")).ToNot(HaveLogicalError())
		Expect(writeRole(map[string]interface{}{"signing_kid": "ed"})).ToNot(HaveLogicalError())

		Expect(writeRole(map[string]interface{}{"sub": "changed"})).ToNot(HaveLogicalError())
		Expect(do(logical.ReadOperation, "roles/app", nil).Data).To(HaveKeyWithValue("signing_kid", "ed"))
		_, sig := issue()
		Expect(header(sig)).To(Equal([]string{"EdDSA", "ed"}))

		By("clearing it explicitly")
		Expect(writeRole(map[string]interface{}{"signing_kid": ""})).ToNot(HaveLogicalError())
		Expect(do(logical.ReadOperation, "roles/app", nil).Data).ToNot(HaveKey("signing_kid"))
		_, sig = issue()
		Expect(header(sig)).To(Equal([]string{"RS256", "rsa"}))
	})

	It("refuses to delete a key a role still signs with", func() {
		Expect(createSigningKeyForAlg(b, storage, "app", "ed", "EdDSA")).ToNot(HaveLogicalError())

		deleteKey := func(kid string) (*logical.Response, error) {
			return b.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.DeleteOperation, Path: "jwks/app/" + kid, Storage: storage,
			})
		}

		By("through the key set's active_kid")
		Expect(deleteKey("rsa")).To(HaveLogicalError())

		By("through signing_kid")
		Expect(writeRole(map[string]interface{}{"signing_kid": "ed"})).ToNot(HaveLogicalError())
		Expect(deleteKey("ed")).To(HaveLogicalError())
		Expect(do(logical.ReadOperation, "jwks/app/ed", nil).Data).To(HaveKey("jwk"))

		By("allowing a key no role signs with")
		Expect(deleteKey("rsa")).ToNot(HaveLogicalError())
		verifierKID = "ed"
		_, sig := issue()
		Expect(header(sig)).To(Equal([]string{"EdDSA", "ed"}))
	})
})
