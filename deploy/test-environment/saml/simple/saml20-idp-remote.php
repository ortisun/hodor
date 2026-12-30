<?php
$metadata[getenv('TEST_IDP') . '/metadata'] = [
    'SingleSignOnService' => [[
        'Binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
        'Location' => getenv('TEST_IDP') . '/sso',
    ]],
    'certData' => getenv('TEST_CERT'),
];
