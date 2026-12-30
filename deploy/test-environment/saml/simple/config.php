<?php
$config = [
    'baseurlpath' => 'https://simple.example.org/',
    'cachedir' => '/tmp/simplesamlphp',
    'secretsalt' => getenv('TEST_SALT'),
    'logging.handler' => 'errorlog',
    'session.cookie.secure' => true,
    'session.cookie.samesite' => 'None',
];

if (getenv('TEST_ACS')) {
    $config['enable.saml20-idp'] = true;
    $config['module.enable'] = ['exampleauth' => true];
}
