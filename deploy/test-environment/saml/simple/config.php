<?php
$config = [
    'baseurlpath' => 'https://simple.example.org/',
    'cachedir' => '/tmp/simplesamlphp',
    'secretsalt' => getenv('TEST_SALT'),
    'logging.handler' => 'errorlog',
    'session.cookie.secure' => true,
    'session.cookie.samesite' => 'None',
];
