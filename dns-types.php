<?php

function dns_type_name($type):string
{
    static $types = [
        0 => 'RDAP',
        1 => 'A',
        2 => 'NS',
        3 => 'MD',
        4 => 'MF',
        5 => 'CNAME',
        6 => 'SOA',
        7 => 'MB',
        8 => 'MG',
        9 => 'MR',
        10 => 'NULL',
        11 => 'WKS',
        12 => 'PTR',
        13 => 'HINFO',
        14 => 'MINFO',
        15 => 'MX',
        16 => 'TXT',
        17 => 'RP',
        18 => 'AFSDB',
        24 => 'SIG',
        25 => 'KEY',
        28 => 'AAAA',
        29 => 'LOC',
        33 => 'SRV',
        35 => 'NAPTR',
        36 => 'KX',
        37 => 'CERT',
        39 => 'DNAME',
        41 => 'OPT',
        43 => 'DS',
        44 => 'SSHFP',
        45 => 'IPSECKEY',
        46 => 'RRSIG',
        47 => 'NSEC',
        48 => 'DNSKEY',
        49 => 'DHCID',
        50 => 'NSEC3',
        51 => 'NSEC3PARAM',
        52 => 'TLSA',
        53 => 'SMIMEA',
        59 => 'CDS',
        60 => 'CDNSKEY',
        61 => 'OPENPGPKEY',
        62 => 'CSYNC',
        63 => 'ZONEMD',
        64 => 'SVCB',
        65 => 'HTTPS',
        99 => 'SPF',
        108 => 'EUI48',
        109 => 'EUI64',
        249 => 'TKEY',
        250 => 'TSIG',
        251 => 'IXFR',
        252 => 'AXFR',
        255 => 'ANY',
        256 => 'URI',
        257 => 'CAA',
    ];
    return ctype_digit((string)$type) ? ($types[(int)$type] ?? 'TYPE' . (int)$type):strtoupper((string)$type);
}
/** Render stored JSON record arrays without JSON punctuation. */

function dns_record_text($value):string
{
    $records = is_array($value) ? $value:json_decode((string)$value, true);
    if (!is_array($records)) {
        return (string)$value;
    }
    return implode("\n", array_map(static function ($record) {
        return is_scalar($record) ? (string)$record:($record === null ? '':json_encode($record));
    }, $records));
}
