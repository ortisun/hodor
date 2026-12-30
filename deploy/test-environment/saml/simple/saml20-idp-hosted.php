<?php
if (getenv('TEST_ACS')) {
    $metadata['https://simple.example.org/saml2/idp/metadata.php'] = [
        'host' => '__DEFAULT__',
        'auth' => 'reader',
        'privatekey' => 'signing-key.pem',
        'certificate' => 'certificate.pem',
        'saml20.sign.response' => false,
        'saml20.sign.assertion' => true,
    ];
}
