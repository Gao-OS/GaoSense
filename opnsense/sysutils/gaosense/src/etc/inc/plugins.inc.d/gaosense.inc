<?php

// OPNsense discovers this callback while building the parent ruleset.
// The hook registers fixed call sites only. All policy stays in Configd.
function gaosense_firewall($fw)
{
    $path = '/usr/local/etc/gaosense-persist';
    clearstatcache(true, $path);
    $stat = @lstat($path);
    if (
        !$stat || $stat['mode'] !== 0100600 || $stat['nlink'] !== 1 ||
        $stat['uid'] !== 0 || $stat['gid'] !== 0
    ) {
        return;
    }

    // Empty until an independent root grant selects a scoped route-to policy.
    $fw->registerAnchor('gaosense_uplink', 'fw', 101, 'head');
    foreach (['nat', 'rdr', 'fw'] as $type) {
        $fw->registerAnchor('gaosense', $type, 100, 'head');
    }
}
