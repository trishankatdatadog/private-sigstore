package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/oauthflow"
	"google.golang.org/protobuf/encoding/protojson"
)

// TODO:
// [x] Use TUF to sign and verify the Trusted Root distributing the certfiicates and/or keys of the private Fulcio and TSA
// [ ] Get the Fulcio and TSA URLs from the Trusted Root (currently not publicly exposed)
// [ ] Make sure payloads really are in-toto predicates

var (
	fulcioURL      *string
	subjectAltName *string
	tsaURL         *string
	tufRoot        *string
)

func usage() {
	fmt.Printf("Usage: %s [OPTIONS] FILE_TO_SIGN\n", os.Args[0])
	flag.PrintDefaults()
}

func init() {
	fulcioURL = flag.String("fulcio-url", "http://localhost:5555", "Fulcio URL")
	subjectAltName = flag.String("subject-alt-name", "trishank.kuppusamy@datadoghq.com", "Subject Alt Name (SAN)")
	tsaURL = flag.String("tsa-url", "https://timestamp.githubapp.com/api/v1/timestamp", "TSA URL")
	tufRoot = flag.String("tuf-root", "../repository/metadata/root.json", "TUF root")

	flag.Parse()
	if flag.NArg() == 0 {
		usage()
		os.Exit(1)
	}
}

func main() {
	// Read the payload (in-toto statement).
	data, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		log.Fatal(err)
	}

	content := &sign.DSSEData{
		Data:        data,
		PayloadType: "application/vnd.in-toto+json",
	}

	// Generate an ephemeral keypair for Fulcio to certify.
	keypair, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		log.Fatal(err)
	}
	publicKeyPem, err := keypair.GetPublicKeyPem()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Ephemeral key:\n%s\n", publicKeyPem)

	// Get an OIDC token from GitHub.
	token, err := oauthflow.OIDConnect("https://oauth2.sigstore.dev/auth", "sigstore", "", "", oauthflow.PublicInstanceGithubIDTokenGetter)
	if err != nil {
		log.Fatal(err)
	}

	// Sign the bundle of content with the ephemeral key.
	fulcioOpts := &sign.FulcioOptions{
		BaseURL: *fulcioURL,
		Timeout: time.Duration(30 * time.Second),
		Retries: 1,
	}
	opts := sign.BundleOptions{}
	opts.CertificateProvider = sign.NewFulcio(fulcioOpts)
	opts.CertificateProviderOptions = &sign.CertificateProviderOptions{
		IDToken: token.RawString,
	}

	tsaOpts := &sign.TimestampAuthorityOptions{
		URL:     *tsaURL,
		Timeout: time.Duration(30 * time.Second),
		Retries: 1,
	}
	opts.TimestampAuthorities = append(opts.TimestampAuthorities, sign.NewTimestampAuthority(tsaOpts))

	bundlePB, err := sign.Bundle(content, keypair, opts)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("\nSigned Sigstore bundle:\n%s\n", protojson.Format(bundlePB))

	bundle, err := bundle.NewBundle(bundlePB)
	if err != nil {
		panic(err)
	}

	// Download the trusted root.
	absTUFRoot, err := filepath.Abs(*tufRoot)
	if err != nil {
		log.Fatal(err)
	}
	tufRoot, err := os.ReadFile(absTUFRoot)
	if err != nil {
		log.Fatal(err)
	}

	tufOptions := &tuf.Options{
		DisableLocalCache: true,
		Root:              tufRoot,
		RepositoryBaseURL: "http://localhost:8080",
	}
	tufClient, err := tuf.New(tufOptions)
	if err != nil {
		log.Fatal(err)
	}

	trustedRootJSON, err := tufClient.GetTarget("trusted_root.json")
	if err != nil {
		log.Fatal(err)
	}

	trustedRoot, err := root.NewTrustedRootFromJSON(trustedRootJSON)
	if err != nil {
		log.Fatal(err)
	}

	// Build a verifier with the trusted root.
	verifier, err := verify.NewSignedEntityVerifier(trustedRoot, verify.WithSignedCertificateTimestamps(1), verify.WithSignedTimestamps(1))
	if err != nil {
		panic(err)
	}

	certID, err := verify.NewShortCertificateIdentity("https://github.com/login/oauth", "", *subjectAltName, "")
	if err != nil {
		panic(err)
	}

	// Verify the bundle.
	// TODO: verify artifact digest.
	result, err := verifier.Verify(bundle, verify.NewPolicy(verify.WithoutArtifactUnsafe(), verify.WithCertificateIdentity(certID)))
	if err != nil {
		panic(err)
	}

	// Print the verification result.
	marshaled, err := json.MarshalIndent(result, "", "   ")
	if err != nil {
		panic(err)
	}
	fmt.Printf("\nVerification result:\n%s\n", string(marshaled))
}
