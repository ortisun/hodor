<?php
$config = [
    'books' => [
        'saml:SP',
        'entityID' => 'urn:test:books',
        'idp' => getenv('TEST_IDP') . '/metadata',
        'NameIDPolicy' => [
            'Format' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
            'AllowCreate' => true,
        ],
    ],
];

if (getenv('TEST_ACS')) {
    $config['reader'] = [
        'exampleauth:StaticSource',
        'email' => ['reader@example.org'],
        'name' => ['Test Reader'],
    ];
}
