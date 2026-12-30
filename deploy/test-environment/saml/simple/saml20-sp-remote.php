<?php
if ($acs = getenv('TEST_ACS')) {
    $metadata[$acs . '/metadata'] = [
        'AssertionConsumerService' => [[
            'index' => 0,
            'isDefault' => true,
            'Location' => $acs,
            'Binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
        ]],
        'NameIDFormat' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
        'authproc' => [
            1 => [
                'class' => 'saml:AttributeNameID',
                'identifyingAttribute' => 'email',
                'Format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
            ],
        ],
    ];
}
