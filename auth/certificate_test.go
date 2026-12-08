package auth

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"github.com/stretchr/testify/suite"
	"testing"
	"time"
)

type CertificateTestSuite struct {
	suite.Suite
}

func (suite *CertificateTestSuite) TestExtractEnhancedRDNSequenceToString() {

	// create a new certificate from the string literal - (doesn't contain extra attribute names)
	commonCert := `-----BEGIN CERTIFICATE-----
MIIC8jCCAdoCCQCdC824csOlXTANBgkqhkiG9w0BAQsFADA7MQswCQYDVQQGEwJU
QzELMAkGA1UECAwCVE4xDTALBgNVBAcMBENJVFkxEDAOBgNVBAoMB0NPTVBBTlkw
HhcNMTgwNjA0MDkwMzA5WhcNMTkwNjA0MDkwMzA5WjA7MQswCQYDVQQGEwJUQzEL
MAkGA1UECAwCVE4xDTALBgNVBAcMBENJVFkxEDAOBgNVBAoMB0NPTVBBTlkwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDYahRnf7gxkjz81VX9JjQ/PiB7
UpGInckBCl5mah/Q3ucr3OvaLLdO4pfmAMTanLxgcTsP7k/yyvZF17IMhQ5wpNzn
zfLlAswQT6sqkNyJUx1MXI5mjAiDDMpUh0c9CnGaZa/LrnTXmQhsv8uzLDPUYb37
iHHjP7isYiG+7YE2CpRwHazj0SYba4HAYw8Z1L8Z6kI1gfdIiqI5DFMBdmQlac3P
YCtYytQd3swCsxf57/M9X+Ct7DVcuPKmR5vv4ONL2YBwtvULX8DA8aApdxIrHCZE
NRaaCUmMSo4JXHbY5CVP6AXdo3Iz+3v485qtF8lk+XU/fQGNTdgs1hmsTNMRAgMB
AAEwDQYJKoZIhvcNAQELBQADggEBAAyvW6yVbfCLMxuQ1Nt61OmKA96fTtdTpLuI
nq9C0XVoFqgrEeobxdH4QbwxduRHWpHEuFskJCBnMbX0d8v63KEN/6I0Ub4niaeP
nvykp3uoKrRwIZo4OxJFuuuLuUw3aAwkKeqsy5HZsKqi9QscHExRKbcIdlkgxzRW
IEPEGk7acMlT20ECjc4zbdza8PKQeBeEVLINJVMRGPZIlo/6z6BxSnINQiWBk1WZ
lXTmJMXGB7/0ECDz2JT1Mbs/q2ijlZywz0xsp+Zdsp1I01wvwqw5M12PHf3buM1w
SoPmZKiBeb+2OQ2n7+FI8ftkqxWw6zjh651brAoy/0zqLTRPh+c=
-----END CERTIFICATE-----
`

	// tests the case where the certificate doesn't contain extra attributes names
	crt := ParseCert(commonCert)

	ers := ExtractEnhancedRDNSequenceToString(crt)

	// add some extra attribute names to the certificate
	obj := asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	extraAttributeValue1 := pkix.AttributeTypeAndValue{Type: obj, Value: "v1"}
	extraAttributeValue2 := pkix.AttributeTypeAndValue{Type: obj, Value: "v2"}
	enhancedCert := crt
	enhancedCert.Subject.Names = append(enhancedCert.Subject.Names, extraAttributeValue1, extraAttributeValue2)
	ers2 := ExtractEnhancedRDNSequenceToString(enhancedCert)

	// cert with all possible supported rdns
	enhancedCert2 := ParseCert(commonCert)
	enhancedCert2.Subject.CommonName = "service/example.com"
	enhancedCert2.Subject.StreetAddress = []string{"7 Street Ave"}
	enhancedCert2.Subject.OrganizationalUnit = []string{"organizational unit 2"}
	enhancedCert2.Subject.PostalCode = []string{"17121"}
	emailObj := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	extraAttributeValuemail := pkix.AttributeTypeAndValue{Type: emailObj, Value: "email@example.com"}
	enhancedCert2.Subject.Names = append(enhancedCert2.Subject.Names, extraAttributeValue1, extraAttributeValue2, extraAttributeValuemail)
	ers3 := ExtractEnhancedRDNSequenceToString(enhancedCert2)

	suite.Equal("O=COMPANY,L=CITY,ST=TN,C=TC", ers)
	suite.Equal("O=COMPANY,L=CITY,ST=TN,C=TC,DC=v1+DC=v2", ers2)
	suite.Equal("E=email@example.com,CN=service/example.com,OU=organizational unit 2,"+
		"O=COMPANY,POSTALCODE=17121,STREET=7 Street Ave,L=CITY,ST=TN,C=TC,DC=v1+DC=v2", ers3)
}

func (suite *CertificateTestSuite) TestExtractEnhancedRDNSequenceToStringMultipleCNs() {

	// subject: /DC=ch/DC=cern/OU=Organic Units/OU=Users/CN=osggracc/CN=744982/CN=Robot: OSG GRACC Accounting
	multiCNCert := `-----BEGIN CERTIFICATE-----
MIIEHTCCAwWgAwIBAgIUPHYY76QW/vcdcdYBuOVZv5JDUtYwDQYJKoZIhvcNAQEL
BQAwgZwxEjAQBgoJkiaJk/IsZAEZFgJjaDEUMBIGCgmSJomT8ixkARkWBGNlcm4x
FjAUBgNVBAsMDU9yZ2FuaWMgVW5pdHMxDjAMBgNVBAsMBVVzZXJzMREwDwYDVQQD
DAhvc2dncmFjYzEPMA0GA1UEAwwGNzQ0OTgyMSQwIgYDVQQDDBtSb2JvdDogT1NH
IEdSQUNDIEFjY291bnRpbmcwIBcNMjYxMjA3MTU0NTU1WhgPMjEyNjExMTMxNTQ1
NTVaMIGcMRIwEAYKCZImiZPyLGQBGRYCY2gxFDASBgoJkiaJk/IsZAEZFgRjZXJu
MRYwFAYDVQQLDA1PcmdhbmljIFVuaXRzMQ4wDAYDVQQLDAVVc2VyczERMA8GA1UE
AwwIb3NnZ3JhY2MxDzANBgNVBAMMBjc0NDk4MjEkMCIGA1UEAwwbUm9ib3Q6IE9T
RyBHUkFDQyBBY2NvdW50aW5nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAuq4uqe81dbtncK447rj6v8yZpAjLpRi8XKna/8J3mAgymRHwfxV06ua4ndEg
bDcdqp5/KIhN1KlsRjWeXX5IbyQlBG1fGJ8vccX0YD+gsFk8ROJBABkXCeLAyvfY
oPOOmbOFgdc6wst4PFVF5B5zERvpK9xgwaEYN3Mx1zSwKuNYlSMtVN53st0w1V3r
Opc7TMFHfBiLAtqznEwOMbq6awQHz5FdiqvhUs3vP4EO1o7P+DaxDg9OhbWvh8tR
qaJ4y6BE46xXXmmSxNeUHCCwomUXyiPYxzoM0HeW3D06FJ9MRUsBMieZIMDNSdw/
uUOu7UN4UPlQrKFgV3QSzjHjKQIDAQABo1MwUTAdBgNVHQ4EFgQUuhY1ra8FCbvL
1QCaWtQKrqZlVigwHwYDVR0jBBgwFoAUuhY1ra8FCbvL1QCaWtQKrqZlVigwDwYD
VR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAVlEkLKiWE4TuMqkBPxrO
3ZyGAl+y5fST2xdSH6dnq8UdPonfkmV0f6wVJXiIiHMtbUP/KvGvhIXOgpYuJCTr
E0lzzV8QpfUdK6SPCF8+dgaDdoUwCeA7jN1qx8134qq3H19gXdyogixlA2+QAjgw
/DXtD/T8P6ouFAmWM5wjGEhttDzAkhFQPF8tI2nCAx4OyEmMINlZgGjg2u03BPlI
bDedudouG/st9Och+SgtNdcHqL4Wx2Mzbvv3bMQwBRNu5K9cqwPBylq/pR64upjs
tImMiilFEmFRwkvH41GiDamr1TO+0QZ7LY5KaZpnrk3AILI0OQk+/9mR2zmgAfkA
aw==
-----END CERTIFICATE-----
`

	crt := ParseCert(multiCNCert)

	suite.Equal("CN=osggracc+CN=744982+CN=Robot: OSG GRACC Accounting,OU=Organic Units+OU=Users,DC=ch+DC=cern",
		ExtractEnhancedRDNSequenceToString(crt))
}

func (suite *CertificateTestSuite) TestExtractEnhancedRDNSequenceToStringMultipleSerialNumbers() {

	// subject: /DC=org/O=Example/OU=Users/CN=alice/CN=bob/serialNumber=111/serialNumber=222
	multiSNCert := `-----BEGIN CERTIFICATE-----
MIIDxTCCAq2gAwIBAgIUODsL70Bf5pNVCHusEfIwqFzGRzYwDQYJKoZIhvcNAQEL
BQAwcTETMBEGCgmSJomT8ixkARkWA29yZzEQMA4GA1UECgwHRXhhbXBsZTEOMAwG
A1UECwwFVXNlcnMxDjAMBgNVBAMMBWFsaWNlMQwwCgYDVQQDDANib2IxDDAKBgNV
BAUTAzExMTEMMAoGA1UEBRMDMjIyMCAXDTI2MTIwNzE1NDU1NVoYDzIxMjYxMTEz
MTU0NTU1WjBxMRMwEQYKCZImiZPyLGQBGRYDb3JnMRAwDgYDVQQKDAdFeGFtcGxl
MQ4wDAYDVQQLDAVVc2VyczEOMAwGA1UEAwwFYWxpY2UxDDAKBgNVBAMMA2JvYjEM
MAoGA1UEBRMDMTExMQwwCgYDVQQFEwMyMjIwggEiMA0GCSqGSIb3DQEBAQUAA4IB
DwAwggEKAoIBAQDH2WmMJbGu6j7clrJRAeW+UJyMhMxdZ3X6bXPGuacfTRLnEWux
6qkEgpBgzBeY3Uo79OWRI9gtTcns59QU2fdCyoGADovbTv8FFZ7BHso8mxoHQsWA
AJnlLEJgmb501MAqFq+9/bbC3gUv71YsNkRTPsMLAmZbUS+5e3N9XAKRZQ+YRQ68
sTrrk7Qto+z85ntd7Xasg5SpcMnHQsG8FkR8jQ209KH8aKj1uqUGjjGeaLh1KFOY
lyOywUajw7W4b7M/h0Kxt+rWvm1ySPStFaPpjU8jD2x6xBLMcOGQ0R8Iuy16mw5E
YCsFD+lOY9N1K/rR0I6tJD1fNYMYluS1/nojAgMBAAGjUzBRMB0GA1UdDgQWBBSE
SyJ+eg9BnB+yMTbdad6iEeCugTAfBgNVHSMEGDAWgBSESyJ+eg9BnB+yMTbdad6i
EeCugTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCvm5vDaKZb
Sr+b95pzBkXjGGVuH1Z+5FyjlHBxCtaqtAZSwgmp5ysjQh0J6BtjbK4R16RAjVVl
wahFXx0509GOCluAxxKEzl+ltCrWZglkloDzWbRKuM4enHwtYnUvGojss2llWGhz
DSeX5UphC7JzsaAEj2AnKbFkoDYdGQmGYIo98UlNsVM8+VgqnsIbs6+U2vFnqM8x
cELQO2Kbp0W3jmbIrmMSNyLkiXk0DNF421lImMfxI8fDJ36f5WkqMW15ibxw/3cA
t92h1FFop8HDoPUgIvJ/DAaIwUwlZzrQ2PIr0zursWIgX7HNXPE7sWVraw/lex8u
OZcsGy6K9Gol
-----END CERTIFICATE-----
`

	crt := ParseCert(multiSNCert)

	suite.Equal("SERIALNUMBER=111+SERIALNUMBER=222,CN=alice+CN=bob,OU=Users,O=Example,DC=org",
		ExtractEnhancedRDNSequenceToString(crt))
}

func (suite *CertificateTestSuite) TestExtractEnhancedRDNSequenceToStringEmptyLastValue() {

	cn := asn1.ObjectIdentifier{2, 5, 4, 3}
	sn := asn1.ObjectIdentifier{2, 5, 4, 5}
	ou := asn1.ObjectIdentifier{2, 5, 4, 11}
	o := asn1.ObjectIdentifier{2, 5, 4, 10}

	certFromRDNs := func(rdns pkix.RDNSequence) *x509.Certificate {
		var name pkix.Name
		name.FillFromRDNSequence(&rdns)
		return &x509.Certificate{Subject: name}
	}

	// the last CN is empty, so pkix.Name.CommonName is empty and ToRDNSequence emits no CN RDN
	emptyCN := certFromRDNs(pkix.RDNSequence{
		{{Type: ou, Value: "Users"}},
		{{Type: cn, Value: "alice"}},
		{{Type: cn, Value: ""}},
	})
	suite.Equal("CN=alice+CN=,OU=Users", ExtractEnhancedRDNSequenceToString(emptyCN))

	// the last SERIALNUMBER is empty, its values belong before the CN
	emptySN := certFromRDNs(pkix.RDNSequence{
		{{Type: o, Value: "Example"}},
		{{Type: cn, Value: "alice"}},
		{{Type: sn, Value: "111"}},
		{{Type: sn, Value: ""}},
	})
	suite.Equal("SERIALNUMBER=111+SERIALNUMBER=,CN=alice,O=Example", ExtractEnhancedRDNSequenceToString(emptySN))
}

func (suite *CertificateTestSuite) TestCertHasExpired() {

	commonCert := `-----BEGIN CERTIFICATE-----
MIIC8jCCAdoCCQCdC824csOlXTANBgkqhkiG9w0BAQsFADA7MQswCQYDVQQGEwJU
QzELMAkGA1UECAwCVE4xDTALBgNVBAcMBENJVFkxEDAOBgNVBAoMB0NPTVBBTlkw
HhcNMTgwNjA0MDkwMzA5WhcNMTkwNjA0MDkwMzA5WjA7MQswCQYDVQQGEwJUQzEL
MAkGA1UECAwCVE4xDTALBgNVBAcMBENJVFkxEDAOBgNVBAoMB0NPTVBBTlkwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDYahRnf7gxkjz81VX9JjQ/PiB7
UpGInckBCl5mah/Q3ucr3OvaLLdO4pfmAMTanLxgcTsP7k/yyvZF17IMhQ5wpNzn
zfLlAswQT6sqkNyJUx1MXI5mjAiDDMpUh0c9CnGaZa/LrnTXmQhsv8uzLDPUYb37
iHHjP7isYiG+7YE2CpRwHazj0SYba4HAYw8Z1L8Z6kI1gfdIiqI5DFMBdmQlac3P
YCtYytQd3swCsxf57/M9X+Ct7DVcuPKmR5vv4ONL2YBwtvULX8DA8aApdxIrHCZE
NRaaCUmMSo4JXHbY5CVP6AXdo3Iz+3v485qtF8lk+XU/fQGNTdgs1hmsTNMRAgMB
AAEwDQYJKoZIhvcNAQELBQADggEBAAyvW6yVbfCLMxuQ1Nt61OmKA96fTtdTpLuI
nq9C0XVoFqgrEeobxdH4QbwxduRHWpHEuFskJCBnMbX0d8v63KEN/6I0Ub4niaeP
nvykp3uoKrRwIZo4OxJFuuuLuUw3aAwkKeqsy5HZsKqi9QscHExRKbcIdlkgxzRW
IEPEGk7acMlT20ECjc4zbdza8PKQeBeEVLINJVMRGPZIlo/6z6BxSnINQiWBk1WZ
lXTmJMXGB7/0ECDz2JT1Mbs/q2ijlZywz0xsp+Zdsp1I01wvwqw5M12PHf3buM1w
SoPmZKiBeb+2OQ2n7+FI8ftkqxWw6zjh651brAoy/0zqLTRPh+c=
-----END CERTIFICATE-----
`

	// tests the case where the certificate doesn't contain extra attributes names
	var crt *x509.Certificate

	crt = ParseCert(commonCert)

	// test the normal case
	// cert has 365 days activation span , so the test will fail after a year, thus we just make the expiration date something in the future that will never be reached
	crt.NotAfter = time.Now().Add(time.Hour * 24)
	err1 := CertHasExpired(crt)

	// expired case
	crt.NotAfter = time.Now().AddDate(0, 0, -1)
	err2 := CertHasExpired(crt)

	//  not active yet
	crt = ParseCert(commonCert)
	// move the not before date a day to the future so the check fails because we haven't reached that date yet
	crt.NotBefore = time.Now().Add(time.Hour * 24)
	// also move the not after date so we can skip the expiration case and check the not before case
	crt.NotAfter = time.Now().Add(time.Hour * 24)
	err3 := CertHasExpired(crt)

	suite.Nil(err1)
	suite.Equal("Your certificate has expired", err2.Error())
	suite.Equal("Your certificate is not active yet", err3.Error())
}

func (suite *CertificateTestSuite) TestValidateClientCertificate() {

	commonCert := `-----BEGIN CERTIFICATE-----
MIIGCDCCA/CgAwIBAgIQKy5u6tl1NmwUim7bo3yMBzANBgkqhkiG9w0BAQwFADCB
hTELMAkGA1UEBhMCR0IxGzAZBgNVBAgTEkdyZWF0ZXIgTWFuY2hlc3RlcjEQMA4G
A1UEBxMHU2FsZm9yZDEaMBgGA1UEChMRQ09NT0RPIENBIExpbWl0ZWQxKzApBgNV
BAMTIkNPTU9ETyBSU0EgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMTQwMjEy
MDAwMDAwWhcNMjkwMjExMjM1OTU5WjCBkDELMAkGA1UEBhMCR0IxGzAZBgNVBAgT
EkdyZWF0ZXIgTWFuY2hlc3RlcjEQMA4GA1UEBxMHU2FsZm9yZDEaMBgGA1UEChMR
Q09NT0RPIENBIExpbWl0ZWQxNjA0BgNVBAMTLUNPTU9ETyBSU0EgRG9tYWluIFZh
bGlkYXRpb24gU2VjdXJlIFNlcnZlciBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEP
ADCCAQoCggEBAI7CAhnhoFmk6zg1jSz9AdDTScBkxwtiBUUWOqigwAwCfx3M28Sh
bXcDow+G+eMGnD4LgYqbSRutA776S9uMIO3Vzl5ljj4Nr0zCsLdFXlIvNN5IJGS0
Qa4Al/e+Z96e0HqnU4A7fK31llVvl0cKfIWLIpeNs4TgllfQcBhglo/uLQeTnaG6
ytHNe+nEKpooIZFNb5JPJaXyejXdJtxGpdCsWTWM/06RQ1A/WZMebFEh7lgUq/51
UHg+TLAchhP6a5i84DuUHoVS3AOTJBhuyydRReZw3iVDpA3hSqXttn7IzW3uLh0n
c13cRTCAquOyQQuvvUSH2rnlG51/ruWFgqUCAwEAAaOCAWUwggFhMB8GA1UdIwQY
MBaAFLuvfgI9+qbxPISOre44mOzZMjLUMB0GA1UdDgQWBBSQr2o6lFoL2JDqElZz
30O0Oija5zAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNV
HSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwGwYDVR0gBBQwEjAGBgRVHSAAMAgG
BmeBDAECATBMBgNVHR8ERTBDMEGgP6A9hjtodHRwOi8vY3JsLmNvbW9kb2NhLmNv
bS9DT01PRE9SU0FDZXJ0aWZpY2F0aW9uQXV0aG9yaXR5LmNybDBxBggrBgEFBQcB
AQRlMGMwOwYIKwYBBQUHMAKGL2h0dHA6Ly9jcnQuY29tb2RvY2EuY29tL0NPTU9E
T1JTQUFkZFRydXN0Q0EuY3J0MCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5jb21v
ZG9jYS5jb20wDQYJKoZIhvcNAQEMBQADggIBAE4rdk+SHGI2ibp3wScF9BzWRJ2p
mj6q1WZmAT7qSeaiNbz69t2Vjpk1mA42GHWx3d1Qcnyu3HeIzg/3kCDKo2cuH1Z/
e+FE6kKVxF0NAVBGFfKBiVlsit2M8RKhjTpCipj4SzR7JzsItG8kO3KdY3RYPBps
P0/HEZrIqPW1N+8QRcZs2eBelSaz662jue5/DJpmNXMyYE7l3YphLG5SEXdoltMY
dVEVABt0iN3hxzgEQyjpFv3ZBdRdRydg1vs4O2xyopT4Qhrf7W8GjEXCBgCq5Ojc
2bXhc3js9iPc0d1sjhqPpepUfJa3w/5Vjo1JXvxku88+vZbrac2/4EjxYoIQ5QxG
V/Iz2tDIY+3GH5QFlkoakdH368+PUq4NCNk+qKBR6cGHdNXJ93SrLlP7u3r7l+L4
HyaPs9Kg4DdbKDsx5Q5XLVq4rXmsXiBmGqW5prU5wfWYQ//u+aen/e7KJD2AFsQX
j4rBYKEMrltDR5FL1ZoXX/nUh8HCjLfn4g8wGTeGrODcQgPmlKidrv0PJFGUzpII
0fxQ8ANAe4hZ7Q7drNJ3gjTcBpUC2JD5Leo31Rpg0Gcg19hCC0Wvgmje3WYkN5Ap
lBlGGSW4gNfL1IYoakRwJiNiqZ+Gb7+6kHDSVneFeO/qJakXzlByjAA6quPbYzSf
+AZxAeKCINT+b72x
-----END CERTIFICATE-----`

	var crt *x509.Certificate

	ctx := context.Background()

	// normal case
	crt = ParseCert(commonCert)
	crt.Subject.CommonName = "localhost"
	crt.DNSNames = []string{"localhost"}

	err1 := ValidateClientCertificate(ctx, crt, "127.0.0.1:8080", true)

	suite.Nil(err1)

	// mismatch
	crt = ParseCert(commonCert)
	crt.Subject.CommonName = "example.com"
	crt.DNSNames = []string{"example.com"}
	err2 := ValidateClientCertificate(ctx, crt, "127.0.0.1:8080", true)
	suite.Equal("x509: certificate is valid for example.com, not localhost", err2.Error())

	// mismatch
	crt = ParseCert(commonCert)
	crt.Subject.CommonName = ""
	err3 := ValidateClientCertificate(ctx, crt, "127.0.0.1:8080", true)
	suite.Equal("x509: certificate is not valid for any names, but wanted to match localhost", err3.Error())

	//mismatch
	crt = ParseCert(commonCert)
	crt.DNSNames = []string{"COMODO RSA Domain Validation Secure Server CA"}
	obj := asn1.ObjectIdentifier{2, 5, 29, 17}
	e1 := pkix.Extension{Id: obj, Critical: false, Value: []byte("")}
	crt.Extensions = append(crt.Extensions, e1)
	err4 := ValidateClientCertificate(ctx, crt, "127.0.0.1:8080", true)
	suite.Equal("x509: certificate is valid for COMODO RSA Domain Validation Secure Server CA, not localhost", err4.Error())

	// false should skip verification and no error should be produced
	err5 := ValidateClientCertificate(ctx, crt, "127.0.0.1:8080", false)
	suite.Nil(err5)
}

func (suite *CertificateTestSuite) TestFormatRdnToString() {

	rdnValues := []string{"V1", "V2", "V3"}
	printableString := FormatRdnToString("RDN", rdnValues)

	suite.Equal("RDN=V1+RDN=V2+RDN=V3", printableString)
}

func (suite *CertificateTestSuite) TestExtractIPSANs() {

	commonCert := `-----BEGIN CERTIFICATE-----
MIIGCDCCA/CgAwIBAgIQKy5u6tl1NmwUim7bo3yMBzANBgkqhkiG9w0BAQwFADCB
hTELMAkGA1UEBhMCR0IxGzAZBgNVBAgTEkdyZWF0ZXIgTWFuY2hlc3RlcjEQMA4G
A1UEBxMHU2FsZm9yZDEaMBgGA1UEChMRQ09NT0RPIENBIExpbWl0ZWQxKzApBgNV
BAMTIkNPTU9ETyBSU0EgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMTQwMjEy
MDAwMDAwWhcNMjkwMjExMjM1OTU5WjCBkDELMAkGA1UEBhMCR0IxGzAZBgNVBAgT
EkdyZWF0ZXIgTWFuY2hlc3RlcjEQMA4GA1UEBxMHU2FsZm9yZDEaMBgGA1UEChMR
Q09NT0RPIENBIExpbWl0ZWQxNjA0BgNVBAMTLUNPTU9ETyBSU0EgRG9tYWluIFZh
bGlkYXRpb24gU2VjdXJlIFNlcnZlciBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEP
ADCCAQoCggEBAI7CAhnhoFmk6zg1jSz9AdDTScBkxwtiBUUWOqigwAwCfx3M28Sh
bXcDow+G+eMGnD4LgYqbSRutA776S9uMIO3Vzl5ljj4Nr0zCsLdFXlIvNN5IJGS0
Qa4Al/e+Z96e0HqnU4A7fK31llVvl0cKfIWLIpeNs4TgllfQcBhglo/uLQeTnaG6
ytHNe+nEKpooIZFNb5JPJaXyejXdJtxGpdCsWTWM/06RQ1A/WZMebFEh7lgUq/51
UHg+TLAchhP6a5i84DuUHoVS3AOTJBhuyydRReZw3iVDpA3hSqXttn7IzW3uLh0n
c13cRTCAquOyQQuvvUSH2rnlG51/ruWFgqUCAwEAAaOCAWUwggFhMB8GA1UdIwQY
MBaAFLuvfgI9+qbxPISOre44mOzZMjLUMB0GA1UdDgQWBBSQr2o6lFoL2JDqElZz
30O0Oija5zAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNV
HSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwGwYDVR0gBBQwEjAGBgRVHSAAMAgG
BmeBDAECATBMBgNVHR8ERTBDMEGgP6A9hjtodHRwOi8vY3JsLmNvbW9kb2NhLmNv
bS9DT01PRE9SU0FDZXJ0aWZpY2F0aW9uQXV0aG9yaXR5LmNybDBxBggrBgEFBQcB
AQRlMGMwOwYIKwYBBQUHMAKGL2h0dHA6Ly9jcnQuY29tb2RvY2EuY29tL0NPTU9E
T1JTQUFkZFRydXN0Q0EuY3J0MCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5jb21v
ZG9jYS5jb20wDQYJKoZIhvcNAQEMBQADggIBAE4rdk+SHGI2ibp3wScF9BzWRJ2p
mj6q1WZmAT7qSeaiNbz69t2Vjpk1mA42GHWx3d1Qcnyu3HeIzg/3kCDKo2cuH1Z/
e+FE6kKVxF0NAVBGFfKBiVlsit2M8RKhjTpCipj4SzR7JzsItG8kO3KdY3RYPBps
P0/HEZrIqPW1N+8QRcZs2eBelSaz662jue5/DJpmNXMyYE7l3YphLG5SEXdoltMY
dVEVABt0iN3hxzgEQyjpFv3ZBdRdRydg1vs4O2xyopT4Qhrf7W8GjEXCBgCq5Ojc
2bXhc3js9iPc0d1sjhqPpepUfJa3w/5Vjo1JXvxku88+vZbrac2/4EjxYoIQ5QxG
V/Iz2tDIY+3GH5QFlkoakdH368+PUq4NCNk+qKBR6cGHdNXJ93SrLlP7u3r7l+L4
HyaPs9Kg4DdbKDsx5Q5XLVq4rXmsXiBmGqW5prU5wfWYQ//u+aen/e7KJD2AFsQX
j4rBYKEMrltDR5FL1ZoXX/nUh8HCjLfn4g8wGTeGrODcQgPmlKidrv0PJFGUzpII
0fxQ8ANAe4hZ7Q7drNJ3gjTcBpUC2JD5Leo31Rpg0Gcg19hCC0Wvgmje3WYkN5Ap
lBlGGSW4gNfL1IYoakRwJiNiqZ+Gb7+6kHDSVneFeO/qJakXzlByjAA6quPbYzSf
+AZxAeKCINT+b72x
-----END CERTIFICATE-----`

	crt := ParseCert(commonCert)
	crt.Extensions = []pkix.Extension{
		{
			Id:    IPSANExtensionID,                           // OID for Subject Alternative Name
			Value: []byte{0x04, 0x04, 0x7F, 0x00, 0x00, 0x01}, // IP address 127.0.0.1 in DER format
		},
	}
	suite.True(HasIPSANs(crt))

	crt.Extensions = []pkix.Extension{}
	suite.False(HasIPSANs(crt))

}

func TestCertificateTestSuite(t *testing.T) {
	suite.Run(t, new(CertificateTestSuite))
}
