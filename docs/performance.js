(function () {
  'use strict';

  var AWS_V091 = [
    { scenario: 'discovery', vu: 1, target: 'hekatekey', p50: 0.39, p95: 0.42, p99: 0.52, rps: 2218, errors: 0, cpu: 58, mem: 36 },
    { scenario: 'discovery', vu: 1, target: 'keycloak', p50: 0.38, p95: 0.49, p99: 0.61, rps: 2151, errors: 0, cpu: 68, mem: 481 },
    { scenario: 'discovery', vu: 16, target: 'hekatekey', p50: 2.44, p95: 3.26, p99: 4.13, rps: 6305, errors: 0, cpu: 185, mem: 36 },
    { scenario: 'discovery', vu: 16, target: 'keycloak', p50: 2.23, p95: 4.91, p99: 8.16, rps: 6183, errors: 0, cpu: 199, mem: 835 },
    { scenario: 'discovery', vu: 64, target: 'hekatekey', p50: 10.57, p95: 12.66, p99: 15.75, rps: 5997, errors: 0, cpu: 173, mem: 44 },
    { scenario: 'discovery', vu: 64, target: 'keycloak', p50: 8.97, p95: 17.66, p99: 24.57, rps: 6503, errors: 0, cpu: 194, mem: 850 },

    { scenario: 'jwks', vu: 1, target: 'hekatekey', p50: 0.23, p95: 0.26, p99: 0.37, rps: 3358, errors: 0, cpu: 43, mem: 41 },
    { scenario: 'jwks', vu: 1, target: 'hekatekey-mldsa', p50: 0.23, p95: 0.26, p99: 0.36, rps: 3426, errors: 0, cpu: 41, mem: 38 },
    { scenario: 'jwks', vu: 1, target: 'keycloak', p50: 0.41, p95: 0.45, p99: 0.55, rps: 2127, errors: 0, cpu: 70, mem: 570 },
    { scenario: 'jwks', vu: 16, target: 'hekatekey', p50: 0.99, p95: 2.28, p99: 4.57, rps: 13285, errors: 0, cpu: 183, mem: 41 },
    { scenario: 'jwks', vu: 16, target: 'hekatekey-mldsa', p50: 1.06, p95: 2.45, p99: 4.38, rps: 12621, errors: 0, cpu: 178, mem: 40 },
    { scenario: 'jwks', vu: 16, target: 'keycloak', p50: 2.48, p95: 5.77, p99: 9.92, rps: 5488, errors: 0, cpu: 198, mem: 568 },
    { scenario: 'jwks', vu: 64, target: 'hekatekey', p50: 4.05, p95: 10.75, p99: 17.75, rps: 13247, errors: 0, cpu: 167, mem: 81 },
    { scenario: 'jwks', vu: 64, target: 'hekatekey-mldsa', p50: 4.30, p95: 10.50, p99: 17.38, rps: 12867, errors: 0, cpu: 171, mem: 81 },
    { scenario: 'jwks', vu: 64, target: 'keycloak', p50: 9.37, p95: 21.06, p99: 31.34, rps: 5980, errors: 0, cpu: 197, mem: 575 },

    { scenario: 'client_credentials', vu: 1, target: 'hekatekey', p50: 2.18, p95: 2.36, p99: 2.53, rps: 440, errors: 0, cpu: 52, mem: 42 },
    { scenario: 'client_credentials', vu: 1, target: 'hekatekey-mldsa', p50: 2.25, p95: 2.50, p99: 2.68, rps: 427, errors: 0, cpu: 56, mem: 43 },
    { scenario: 'client_credentials', vu: 1, target: 'keycloak', p50: 1.54, p95: 2.25, p99: 2.60, rps: 570, errors: 0, cpu: 108, mem: 600 },
    { scenario: 'client_credentials', vu: 16, target: 'hekatekey', p50: 10.52, p95: 14.35, p99: 16.66, rps: 1468, errors: 0, cpu: 162, mem: 44 },
    { scenario: 'client_credentials', vu: 16, target: 'hekatekey-mldsa', p50: 10.85, p95: 14.83, p99: 17.22, rps: 1424, errors: 0, cpu: 173, mem: 52 },
    { scenario: 'client_credentials', vu: 16, target: 'keycloak', p50: 10.10, p95: 18.55, p99: 27.25, rps: 1485, errors: 0, cpu: 199, mem: 601 },
    { scenario: 'client_credentials', vu: 64, target: 'hekatekey', p50: 45.48, p95: 49.64, p99: 53.60, rps: 1393, errors: 0, cpu: 145, mem: 76 },
    { scenario: 'client_credentials', vu: 64, target: 'hekatekey-mldsa', p50: 47.23, p95: 51.77, p99: 55.82, rps: 1349, errors: 0, cpu: 160, mem: 75 },
    { scenario: 'client_credentials', vu: 64, target: 'keycloak', p50: 33.45, p95: 80.01, p99: 113.81, rps: 1685, errors: 0, cpu: 196, mem: 625 },

    { scenario: 'introspection', vu: 1, target: 'hekatekey', p50: 3.57, p95: 3.79, p99: 3.99, rps: 271, errors: 0, cpu: 50, mem: 50 },
    { scenario: 'introspection', vu: 1, target: 'hekatekey-mldsa', p50: 3.44, p95: 3.72, p99: 3.92, rps: 282, errors: 0, cpu: 52, mem: 51 },
    { scenario: 'introspection', vu: 1, target: 'keycloak', p50: 1.63, p95: 1.93, p99: 2.22, rps: 553, errors: 0, cpu: 101, mem: 629 },
    { scenario: 'introspection', vu: 16, target: 'hekatekey', p50: 17.40, p95: 21.27, p99: 23.93, rps: 902, errors: 0, cpu: 154, mem: 53 },
    { scenario: 'introspection', vu: 16, target: 'hekatekey-mldsa', p50: 16.85, p95: 20.80, p99: 23.44, rps: 929, errors: 0, cpu: 161, mem: 56 },
    { scenario: 'introspection', vu: 16, target: 'keycloak', p50: 13.71, p95: 23.27, p99: 31.72, rps: 1117, errors: 0, cpu: 197, mem: 630 },
    { scenario: 'introspection', vu: 64, target: 'hekatekey', p50: 69.34, p95: 75.98, p99: 80.36, rps: 915, errors: 0, cpu: 151, mem: 73 },
    { scenario: 'introspection', vu: 64, target: 'hekatekey-mldsa', p50: 69.09, p95: 74.84, p99: 79.99, rps: 920, errors: 0, cpu: 155, mem: 60 },
    { scenario: 'introspection', vu: 64, target: 'keycloak', p50: 46.97, p95: 113.33, p99: 178.31, rps: 1197, errors: 0, cpu: 194, mem: 632 },

    { scenario: 'refresh', vu: 1, target: 'hekatekey', p50: 5.04, p95: 5.52, p99: 6.20, rps: 192, errors: 0, cpu: 43, mem: 49 },
    { scenario: 'refresh', vu: 1, target: 'hekatekey-mldsa', p50: 5.49, p95: 5.90, p99: 6.17, rps: 177, errors: 0, cpu: 45, mem: 52 },
    { scenario: 'refresh', vu: 1, target: 'keycloak', p50: 1.54, p95: 1.80, p99: 2.27, rps: 576, errors: 0, cpu: 95, mem: 632 },
    { scenario: 'refresh', vu: 16, target: 'hekatekey', p50: 22.52, p95: 27.82, p99: 31.58, rps: 698, errors: 0, cpu: 144, mem: 70 },
    { scenario: 'refresh', vu: 16, target: 'hekatekey-mldsa', p50: 22.58, p95: 28.23, p99: 31.78, rps: 696, errors: 0, cpu: 153, mem: 71 },
    { scenario: 'refresh', vu: 16, target: 'keycloak', p50: 13.36, p95: 24.99, p99: 42.18, rps: 1111, errors: 0, cpu: 191, mem: 631 },
    { scenario: 'refresh', vu: 64, target: 'hekatekey', p50: 87.70, p95: 99.90, p99: 119.07, rps: 717, errors: 0, cpu: 137, mem: 76 },
    { scenario: 'refresh', vu: 64, target: 'hekatekey-mldsa', p50: 91.71, p95: 102.88, p99: 121.28, rps: 689, errors: 0, cpu: 151, mem: 73 },
    { scenario: 'refresh', vu: 64, target: 'keycloak', p50: 48.68, p95: 132.31, p99: 206.93, rps: 1112, errors: 0, cpu: 192, mem: 636 },

    { scenario: 'userinfo', vu: 1, target: 'hekatekey', p50: 2.30, p95: 2.58, p99: 2.76, rps: 415, errors: 0, cpu: 61, mem: 52 },
    { scenario: 'userinfo', vu: 1, target: 'hekatekey-mldsa', p50: 2.57, p95: 2.80, p99: 2.96, rps: 379, errors: 0, cpu: 64, mem: 51 },
    { scenario: 'userinfo', vu: 1, target: 'keycloak', p50: 1.21, p95: 1.35, p99: 1.46, rps: 765, errors: 0, cpu: 98, mem: 636 },
    { scenario: 'userinfo', vu: 16, target: 'hekatekey', p50: 12.31, p95: 14.94, p99: 17.30, rps: 1272, errors: 0, cpu: 166, mem: 51 },
    { scenario: 'userinfo', vu: 16, target: 'hekatekey-mldsa', p50: 12.86, p95: 15.96, p99: 18.83, rps: 1215, errors: 0, cpu: 168, mem: 51 },
    { scenario: 'userinfo', vu: 16, target: 'keycloak', p50: 10.24, p95: 15.81, p99: 25.12, rps: 1513, errors: 0, cpu: 194, mem: 632 },
    { scenario: 'userinfo', vu: 64, target: 'hekatekey', p50: 51.49, p95: 56.28, p99: 60.63, rps: 1232, errors: 0, cpu: 158, mem: 73 },
    { scenario: 'userinfo', vu: 64, target: 'hekatekey-mldsa', p50: 52.37, p95: 56.34, p99: 61.03, rps: 1212, errors: 0, cpu: 162, mem: 75 },
    { scenario: 'userinfo', vu: 64, target: 'keycloak', p50: 38.50, p95: 86.06, p99: 151.36, rps: 1539, errors: 0, cpu: 192, mem: 636 },

    { scenario: 'authcode', vu: 1, target: 'hekatekey', p50: 65.11, p95: 67.38, p99: 69.51, rps: 15, errors: 0, cpu: 58, mem: 73 },
    { scenario: 'authcode', vu: 1, target: 'hekatekey-mldsa', p50: 65.24, p95: 68.32, p99: 72.07, rps: 15, errors: 0, cpu: 61, mem: 71 },
    { scenario: 'authcode', vu: 1, target: 'keycloak', p50: 35.80, p95: 37.86, p99: 45.84, rps: 28, errors: 0, cpu: 109, mem: 638 },
    { scenario: 'authcode', vu: 16, target: 'hekatekey', p50: 346.63, p95: 365.88, p99: 380.04, rps: 47, errors: 0, cpu: 166, mem: 84 },
    { scenario: 'authcode', vu: 16, target: 'hekatekey-mldsa', p50: 346.32, p95: 363.34, p99: 370.70, rps: 47, errors: 0, cpu: 169, mem: 71 },
    { scenario: 'authcode', vu: 16, target: 'keycloak', p50: 287.28, p95: 356.27, p99: 402.56, rps: 55, errors: 0, cpu: 201, mem: 637 },
    { scenario: 'authcode', vu: 64, target: 'hekatekey', p50: 1385.81, p95: 1418.20, p99: 1457.74, rps: 49, errors: 0, cpu: 160, mem: 84 },
    { scenario: 'authcode', vu: 64, target: 'hekatekey-mldsa', p50: 1377.01, p95: 1415.59, p99: 1435.56, rps: 49, errors: 0, cpu: 160, mem: 85 },
    { scenario: 'authcode', vu: 64, target: 'keycloak', p50: 1119.03, p95: 1262.12, p99: 1346.84, rps: 60, errors: 0, cpu: 190, mem: 644 },

    { scenario: 'bad_secret', vu: 1, target: 'hekatekey', p50: 22.04, p95: 22.66, p99: 22.99, rps: 45, errors: 0, cpu: 95, mem: 77 },
    { scenario: 'bad_secret', vu: 1, target: 'keycloak', p50: 0.38, p95: 0.46, p99: 0.54, rps: 2231, errors: 0, cpu: 88, mem: 645 },
    { scenario: 'bad_secret', vu: 16, target: 'hekatekey', p50: 312.59, p95: 318.28, p99: 319.38, rps: 52, errors: 0, cpu: 102, mem: 78 },
    { scenario: 'bad_secret', vu: 16, target: 'keycloak', p50: 2.18, p95: 4.37, p99: 6.09, rps: 6536, errors: 0, cpu: 197, mem: 1010 },
    { scenario: 'bad_secret', vu: 64, target: 'hekatekey', p50: 1249.94, p95: 1274.27, p99: 1280.99, rps: 54, errors: 0, cpu: 97, mem: 80 },
    { scenario: 'bad_secret', vu: 64, target: 'keycloak', p50: 8.51, p95: 16.69, p99: 20.55, rps: 6766, errors: 0, cpu: 204, mem: 1018 }
  ];

  var AWS_MVM = [
    { scenario: 'jwks', vu: 16, target: 'hekatekey', p50: 0.21, p95: 0.34, p99: null, rps: 64430, errors: 0, cpu: null, mem: 106 },
    { scenario: 'jwks', vu: 16, target: 'hekatekey-mldsa', p50: 0.24, p95: 0.41, p99: null, rps: 53217, errors: 0, cpu: null, mem: 108 },
    { scenario: 'jwks', vu: 16, target: 'keycloak', p50: 2.13, p95: 3.76, p99: null, rps: 6860, errors: 0, cpu: null, mem: 730 },
    { scenario: 'jwks', vu: 64, target: 'hekatekey', p50: 0.91, p95: 1.51, p99: null, rps: 64170, errors: 0, cpu: null, mem: 106 },
    { scenario: 'jwks', vu: 64, target: 'hekatekey-mldsa', p50: 1.05, p95: 2.15, p99: null, rps: 52739, errors: 0, cpu: null, mem: 108 },
    { scenario: 'jwks', vu: 64, target: 'keycloak', p50: 7.76, p95: 14.39, p99: null, rps: 7898, errors: 0, cpu: null, mem: 730 },
    { scenario: 'discovery', vu: 64, target: 'hekatekey', p50: 8.13, p95: 9.16, p99: null, rps: 7732, errors: 0, cpu: null, mem: 106 },
    { scenario: 'discovery', vu: 64, target: 'hekatekey-mldsa', p50: 5.10, p95: 5.83, p99: null, rps: 12191, errors: 0, cpu: null, mem: 108 },
    { scenario: 'discovery', vu: 64, target: 'keycloak', p50: 7.30, p95: 13.77, p99: null, rps: 8352, errors: 0, cpu: null, mem: 730 },
    { scenario: 'client_credentials', vu: 64, target: 'hekatekey', p50: 41.07, p95: 44.97, p99: null, rps: 1541, errors: 0, cpu: null, mem: 106 },
    { scenario: 'client_credentials', vu: 64, target: 'hekatekey-mldsa', p50: 27.00, p95: 31.17, p99: null, rps: 2322, errors: 0, cpu: null, mem: 108 },
    { scenario: 'client_credentials', vu: 64, target: 'keycloak', p50: 33.59, p95: 55.88, p99: null, rps: 1817, errors: 0, cpu: null, mem: 730 },
    { scenario: 'introspection', vu: 64, target: 'hekatekey', p50: 57.75, p95: 63.41, p99: null, rps: 1092, errors: 0, cpu: null, mem: 106 },
    { scenario: 'introspection', vu: 64, target: 'hekatekey-mldsa', p50: 52.71, p95: 67.32, p99: null, rps: 1180, errors: 0, cpu: null, mem: 108 },
    { scenario: 'introspection', vu: 64, target: 'keycloak', p50: 45.83, p95: 74.06, p99: null, rps: 1368, errors: 0, cpu: null, mem: 730 },
    { scenario: 'userinfo', vu: 64, target: 'hekatekey', p50: 58.77, p95: 76.64, p99: null, rps: 1041, errors: 0, cpu: null, mem: 106 },
    { scenario: 'userinfo', vu: 64, target: 'hekatekey-mldsa', p50: 32.20, p95: 41.88, p99: null, rps: 1888, errors: 0, cpu: null, mem: 108 },
    { scenario: 'userinfo', vu: 64, target: 'keycloak', p50: 25.64, p95: 106.51, p99: null, rps: 1930, errors: 0, cpu: null, mem: 730 },
    { scenario: 'refresh', vu: 64, target: 'hekatekey', p50: 179.00, p95: 240.00, p99: null, rps: 232, errors: 0, cpu: null, mem: 106 },
    { scenario: 'refresh', vu: 64, target: 'hekatekey-mldsa', p50: 115.00, p95: 149.00, p99: null, rps: 410, errors: 0, cpu: null, mem: 108 },
    { scenario: 'refresh', vu: 64, target: 'keycloak', p50: 49.10, p95: 77.40, p99: null, rps: 1124, errors: 0, cpu: null, mem: 730 },
    { scenario: 'authcode', vu: 64, target: 'hekatekey', p50: 1611.00, p95: 1729.00, p99: null, rps: 159, errors: 0, cpu: null, mem: 106 },
    { scenario: 'authcode', vu: 64, target: 'hekatekey-mldsa', p50: 1150.00, p95: 1234.00, p99: null, rps: 222, errors: 0, cpu: null, mem: 108 },
    { scenario: 'authcode', vu: 64, target: 'keycloak', p50: 1080.00, p95: 1239.00, p99: null, rps: 188, errors: 0, cpu: null, mem: 730 }
  ];

  var DOCKER_LOCAL = [
    { scenario: 'discovery', vu: 64, target: 'hekatekey', p50: 2.15, p95: 3.19, p99: 5.00, rps: 28945, errors: 0, cpu: 168, mem: 30 },
    { scenario: 'discovery', vu: 64, target: 'keycloak', p50: 0.82, p95: 4.43, p99: 70.26, rps: 19478, errors: 0, cpu: 195, mem: 852 },
    { scenario: 'jwks', vu: 64, target: 'hekatekey', p50: 0.81, p95: 1.92, p99: 3.92, rps: 67183, errors: 0, cpu: 146, mem: 47 },
    { scenario: 'jwks', vu: 64, target: 'keycloak', p50: 0.90, p95: 5.76, p99: 72.93, rps: 17133, errors: 0, cpu: 192, mem: 942 },
    { scenario: 'client_credentials', vu: 64, target: 'hekatekey', p50: 8.26, p95: 41.12, p99: 50.20, rps: 5328, errors: 0, cpu: 127, mem: 56 },
    { scenario: 'client_credentials', vu: 64, target: 'keycloak', p50: 3.08, p95: 74.25, p99: 82.18, rps: 5676, errors: 0, cpu: 191, mem: 1009 },
    { scenario: 'introspection', vu: 64, target: 'hekatekey', p50: 13.11, p95: 48.50, p99: 56.99, rps: 3404, errors: 0, cpu: 127, mem: 53 },
    { scenario: 'introspection', vu: 64, target: 'keycloak', p50: 6.74, p95: 92.87, p99: 102.83, rps: 2330, errors: 0, cpu: 194, mem: 770 },
    { scenario: 'refresh', vu: 64, target: 'hekatekey', p50: 41.30, p95: 48.81, p99: 59.23, rps: 1508, errors: 0, cpu: 153, mem: 75 },
    { scenario: 'refresh', vu: 64, target: 'keycloak', p50: 6.02, p95: 90.38, p99: 102.28, rps: 2607, errors: 0, cpu: 190, mem: 785 },
    { scenario: 'userinfo', vu: 64, target: 'hekatekey', p50: 9.89, p95: 40.21, p99: 50.67, rps: 4651, errors: 0, cpu: 132, mem: 71 },
    { scenario: 'userinfo', vu: 64, target: 'keycloak', p50: 4.59, p95: 93.17, p99: 103.67, rps: 2717, errors: 0, cpu: 193, mem: 783 },
    { scenario: 'authcode', vu: 64, target: 'hekatekey', p50: 495.60, p95: 531.34, p99: 555.04, rps: 131, errors: 0, cpu: 185, mem: 79 },
    { scenario: 'authcode', vu: 64, target: 'keycloak', p50: 522.22, p95: 623.85, p99: 688.70, rps: 122, errors: 0, cpu: 201, mem: 792 },
    { scenario: 'bad_secret', vu: 64, target: 'hekatekey', p50: 383.38, p95: 397.33, p99: 521.74, rps: 169, errors: 0, cpu: 199, mem: 98 },
    { scenario: 'bad_secret', vu: 64, target: 'keycloak', p50: 1.29, p95: 4.81, p99: 33.05, rps: 25899, errors: 0, cpu: 199, mem: 1009 }
  ];

  var SUITES = {
    'aws-v091': AWS_V091,
    'aws-mvm': AWS_MVM,
    'docker': DOCKER_LOCAL
  };

  var METRICS = {
    p99: { label: 'p99 Tail Latency', unit: 'ms', lowerIsBetter: true, fmt: function (v) { return v.toFixed(2) + ' ms'; } },
    p95: { label: 'p95 Latency', unit: 'ms', lowerIsBetter: true, fmt: function (v) { return v.toFixed(2) + ' ms'; } },
    p50: { label: 'p50 Median Latency', unit: 'ms', lowerIsBetter: true, fmt: function (v) { return v.toFixed(2) + ' ms'; } },
    rps: { label: 'Throughput', unit: 'req/s', lowerIsBetter: false, fmt: function (v) { return v.toLocaleString('en-US') + ' /s'; } },
    mem: { label: 'Peak Resident Memory (RSS)', unit: 'MiB', lowerIsBetter: true, fmt: function (v) { return v.toLocaleString('en-US') + ' MiB'; } },
    cpu: { label: 'Average Server CPU (200% = 2 cores)', unit: '%', lowerIsBetter: true, fmt: function (v) { return v + '%'; } }
  };

  var TARGET_META = {
    hekatekey: { name: 'HekateKey ES256', cls: 'hk' },
    'hekatekey-mldsa': { name: 'HekateKey ML-DSA-65', cls: 'pqc' },
    keycloak: { name: 'Keycloak 26.8.4', cls: 'kc' }
  };

  var CORE_SCENARIOS = ['jwks', 'discovery', 'client_credentials', 'introspection', 'userinfo', 'refresh', 'authcode'];

  var state = {
    vu: 64,
    metric: 'p99',
    includeBadSecret: false,
    suite: 'aws-v091',
    filterScenario: 'all',
    filterVu: 'all',
    filterTarget: 'all',
    sortKey: null,
    sortDir: 1
  };

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function renderExplorer() {
    var host = document.getElementById('explorer-bars');
    var title = document.getElementById('explorer-title');
    var sub = document.getElementById('explorer-sub');
    var meta = METRICS[state.metric];
    title.textContent = meta.label + ' at ' + state.vu + (state.vu === 1 ? ' VU' : ' VUs');
    sub.textContent = (meta.lowerIsBetter ? 'Lower is better' : 'Higher is better') + ' · ' + meta.unit + ' · AWS c7g.xlarge (v0.9.1)';
    clear(host);

    var scenarios = CORE_SCENARIOS.slice();
    if (state.includeBadSecret) scenarios.push('bad_secret');

    scenarios.forEach(function (sc) {
      var rows = AWS_V091.filter(function (r) { return r.scenario === sc && r.vu === state.vu; });
      if (!rows.length) return;
      var maxVal = Math.max.apply(null, rows.map(function (r) { return r[state.metric] || 0; })) || 1;
      var hk = rows.find(function (r) { return r.target === 'hekatekey'; });
      var kc = rows.find(function (r) { return r.target === 'keycloak'; });

      var group = el('div', 'bar-group');
      var hd = el('div', 'bar-group-hd');
      var tWrap = el('span', 'bar-group-title');
      tWrap.appendChild(el('code', null, sc));
      if (sc === 'bad_secret') {
        tWrap.appendChild(el('span', 'delta-badge note', 'Argon2id vs plaintext'));
      }
      hd.appendChild(tWrap);

      if (hk && kc && sc !== 'bad_secret') {
        var hv = hk[state.metric];
        var kv = kc[state.metric];
        var badge = el('span', 'delta-badge');
        if (meta.lowerIsBetter) {
          if (hv < kv) {
            badge.className = 'delta-badge win';
            badge.textContent = (kv / hv).toFixed(1) + '× lower';
          } else {
            badge.textContent = '+' + Math.round(((hv - kv) / kv) * 100) + '% vs KC';
          }
        } else {
          if (hv > kv) {
            badge.className = 'delta-badge win';
            badge.textContent = (hv / kv).toFixed(1) + '× faster';
          } else {
            badge.textContent = Math.round(((hv - kv) / kv) * 100) + '% vs KC';
          }
        }
        hd.appendChild(badge);
      }
      group.appendChild(hd);

      rows.forEach(function (r) {
        var tm = TARGET_META[r.target];
        var row = el('div', 'bar-row');
        row.appendChild(el('span', 'bar-name', tm.name));
        var track = el('div', 'bar-track');
        var fill = el('div', 'bar-fill ' + tm.cls);
        var pct = Math.max(2, (r[state.metric] / maxVal) * 100);
        fill.style.width = pct.toFixed(1) + '%';
        track.appendChild(fill);
        row.appendChild(track);
        var val = el('span', 'bar-val' + (r.target === 'keycloak' ? ' muted' : ''), meta.fmt(r[state.metric]));
        row.appendChild(val);
        group.appendChild(row);
      });
      host.appendChild(group);
    });
  }

  function renderScalingCurves() {
    var grid = document.getElementById('curves-grid');
    clear(grid);
    var curveScenarios = ['jwks', 'discovery', 'client_credentials', 'introspection', 'userinfo', 'refresh'];
    var vus = [1, 16, 64];
    var xs = [34, 150, 266];
    var W = 300;
    var H = 132;
    var padTop = 14;
    var padBot = 24;

    curveScenarios.forEach(function (sc) {
      var rows = AWS_V091.filter(function (r) { return r.scenario === sc; });
      var maxY = Math.max.apply(null, rows.map(function (r) { return r.p99; })) * 1.12;
      var hk64 = rows.find(function (r) { return r.target === 'hekatekey' && r.vu === 64; });
      var kc64 = rows.find(function (r) { return r.target === 'keycloak' && r.vu === 64; });

      var card = el('div', 'curve-card');
      var hd = el('div', 'curve-hd');
      hd.appendChild(el('code', null, sc));
      if (hk64 && kc64) {
        hd.appendChild(el('span', 'delta-badge win', (kc64.p99 / hk64.p99).toFixed(1) + '× lower p99'));
      }
      card.appendChild(hd);

      var svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'curve-svg', role: 'img', 'aria-label': sc + ' p99 scaling curve across 1, 16, and 64 VUs' });

      [0, 0.5, 1].forEach(function (frac) {
        var y = padTop + (H - padTop - padBot) * (1 - frac);
        svg.appendChild(svgEl('line', {
          x1: 28, y1: y.toFixed(1), x2: W - 12, y2: y.toFixed(1),
          stroke: 'currentColor', 'stroke-opacity': frac === 0 ? '0.24' : '0.10',
          'stroke-dasharray': frac === 0 ? '' : '3 3'
        }));
        var lbl = svgEl('text', {
          x: 24, y: (y + 3).toFixed(1), 'text-anchor': 'end',
          fill: 'currentColor', opacity: '0.55', 'font-size': '9.5', 'font-family': 'JetBrains Mono, monospace'
        });
        lbl.textContent = (maxY * frac).toFixed(maxY < 20 ? 0 : 0);
        svg.appendChild(lbl);
      });

      vus.forEach(function (vu, i) {
        var xl = svgEl('text', {
          x: xs[i], y: H - 6, 'text-anchor': 'middle',
          fill: 'currentColor', opacity: '0.6', 'font-size': '10', 'font-family': 'JetBrains Mono, monospace'
        });
        xl.textContent = vu + ' VU' + (vu > 1 ? 's' : '');
        svg.appendChild(xl);
      });

      var seriesOrder = [
        { key: 'keycloak', color: 'var(--ty-slate)', dash: '4 3', width: 2 },
        { key: 'hekatekey-mldsa', color: 'var(--ty-gold)', dash: '', width: 2.2 },
        { key: 'hekatekey', color: 'var(--ty-brand)', dash: '', width: 2.6 }
      ];

      seriesOrder.forEach(function (s) {
        var pts = [];
        vus.forEach(function (vu, i) {
          var found = rows.find(function (r) { return r.target === s.key && r.vu === vu; });
          if (found) {
            var y = padTop + (H - padTop - padBot) * (1 - found.p99 / maxY);
            pts.push({ x: xs[i], y: y, v: found.p99 });
          }
        });
        if (!pts.length) return;
        var poly = svgEl('polyline', {
          fill: 'none', stroke: s.color, 'stroke-width': s.width,
          'stroke-linecap': 'round', 'stroke-linejoin': 'round',
          points: pts.map(function (p) { return p.x + ',' + p.y.toFixed(1); }).join(' ')
        });
        if (s.dash) poly.setAttribute('stroke-dasharray', s.dash);
        svg.appendChild(poly);
        pts.forEach(function (p) {
          svg.appendChild(svgEl('circle', { cx: p.x, cy: p.y.toFixed(1), r: 3.3, fill: s.color }));
        });
      });

      card.appendChild(svg);
      var foot = el('div', 'curve-foot');
      foot.appendChild(el('span', null, '64 VU HK: ' + (hk64 ? hk64.p99.toFixed(1) + ' ms' : '—')));
      foot.appendChild(el('span', null, 'KC: ' + (kc64 ? kc64.p99.toFixed(1) + ' ms' : '—')));
      card.appendChild(foot);
      grid.appendChild(card);
    });
  }

  function renderPqcDeltas() {
    var host = document.getElementById('pqc-delta-bars');
    clear(host);
    var list = ['jwks', 'client_credentials', 'introspection', 'userinfo', 'refresh', 'authcode'];
    list.forEach(function (sc) {
      var es = AWS_V091.find(function (r) { return r.scenario === sc && r.vu === 64 && r.target === 'hekatekey'; });
      var pq = AWS_V091.find(function (r) { return r.scenario === sc && r.vu === 64 && r.target === 'hekatekey-mldsa'; });
      if (!es || !pq) return;
      var maxRps = Math.max(es.rps, pq.rps);
      var diffPct = ((pq.rps - es.rps) / es.rps) * 100;
      var group = el('div', 'bar-group');
      var hd = el('div', 'bar-group-hd');
      hd.appendChild(el('code', null, sc));
      var sign = diffPct >= 0 ? '+' : '';
      hd.appendChild(el('span', 'delta-badge pqc', sign + diffPct.toFixed(1) + '% req/s'));
      group.appendChild(hd);

      [
        { label: 'ES256', cls: 'hk', val: es.rps },
        { label: 'ML-DSA-65', cls: 'pqc', val: pq.rps }
      ].forEach(function (item) {
        var row = el('div', 'bar-row');
        row.appendChild(el('span', 'bar-name', item.label));
        var track = el('div', 'bar-track');
        var fill = el('div', 'bar-fill ' + item.cls);
        fill.style.width = ((item.val / maxRps) * 100).toFixed(1) + '%';
        track.appendChild(fill);
        row.appendChild(track);
        row.appendChild(el('span', 'bar-val', item.val.toLocaleString('en-US') + ' /s'));
        group.appendChild(row);
      });
      host.appendChild(group);
    });
  }

  function populateTableFilters() {
    var data = SUITES[state.suite];
    var scSel = document.getElementById('filter-scenario');
    var tgSel = document.getElementById('filter-target');
    var scenarios = [];
    var targets = [];
    data.forEach(function (r) {
      if (scenarios.indexOf(r.scenario) === -1) scenarios.push(r.scenario);
      if (targets.indexOf(r.target) === -1) targets.push(r.target);
    });
    clear(scSel);
    scSel.appendChild(el('option', null, 'All scenarios')).value = 'all';
    scenarios.forEach(function (s) {
      var o = el('option', null, s);
      o.value = s;
      scSel.appendChild(o);
    });
    clear(tgSel);
    tgSel.appendChild(el('option', null, 'All targets')).value = 'all';
    targets.forEach(function (t) {
      var o = el('option', null, TARGET_META[t].name);
      o.value = t;
      tgSel.appendChild(o);
    });
    state.filterScenario = 'all';
    state.filterTarget = 'all';
    state.filterVu = 'all';
    document.getElementById('filter-vu').value = 'all';
  }

  function renderTable() {
    var tbody = document.getElementById('raw-tbody');
    clear(tbody);
    var rows = SUITES[state.suite].filter(function (r) {
      if (state.filterScenario !== 'all' && r.scenario !== state.filterScenario) return false;
      if (state.filterVu !== 'all' && String(r.vu) !== state.filterVu) return false;
      if (state.filterTarget !== 'all' && r.target !== state.filterTarget) return false;
      return true;
    });

    if (state.sortKey) {
      rows = rows.slice().sort(function (a, b) {
        var av = a[state.sortKey];
        var bv = b[state.sortKey];
        if (av === null || av === undefined) return 1;
        if (bv === null || bv === undefined) return -1;
        if (typeof av === 'string') return av.localeCompare(bv) * state.sortDir;
        return (av - bv) * state.sortDir;
      });
    }

    var bestP99 = {};
    var bestRps = {};
    SUITES[state.suite].forEach(function (r) {
      var k = r.scenario + ':' + r.vu;
      if (r.p99 !== null && (bestP99[k] === undefined || r.p99 < bestP99[k])) bestP99[k] = r.p99;
      if (bestRps[k] === undefined || r.rps > bestRps[k]) bestRps[k] = r.rps;
    });

    rows.forEach(function (r) {
      var k = r.scenario + ':' + r.vu;
      var tr = document.createElement('tr');
      var tdSc = document.createElement('td');
      tdSc.appendChild(el('code', null, r.scenario));
      tr.appendChild(tdSc);
      tr.appendChild(el('td', 'num', r.vu));

      var tdTg = document.createElement('td');
      var tm = TARGET_META[r.target];
      tdTg.appendChild(el('span', 'target-pill ' + tm.cls, tm.name));
      tr.appendChild(tdTg);

      tr.appendChild(el('td', 'num', r.p50.toFixed(2)));
      tr.appendChild(el('td', 'num', r.p95.toFixed(2)));
      var p99Cls = 'num' + (r.p99 !== null && r.p99 === bestP99[k] && r.scenario !== 'bad_secret' ? ' best-cell' : '');
      tr.appendChild(el('td', p99Cls, r.p99 === null ? '—' : r.p99.toFixed(2)));
      var rpsCls = 'num' + (r.rps === bestRps[k] && r.scenario !== 'bad_secret' ? ' best-cell' : '');
      tr.appendChild(el('td', rpsCls, r.rps.toLocaleString('en-US')));
      tr.appendChild(el('td', 'num', r.cpu === null ? '—' : r.cpu + '%'));
      tr.appendChild(el('td', 'num', r.mem === null ? '—' : r.mem.toLocaleString('en-US')));
      tr.appendChild(el('td', 'num', r.errors));
      tbody.appendChild(tr);
    });
  }

  function wireControls() {
    document.querySelectorAll('#vu-controls [data-vu]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.vu = Number(btn.getAttribute('data-vu'));
        document.querySelectorAll('#vu-controls [data-vu]').forEach(function (b) {
          b.setAttribute('aria-pressed', String(b === btn));
        });
        renderExplorer();
      });
    });

    document.querySelectorAll('#metric-controls [data-metric]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.metric = btn.getAttribute('data-metric');
        document.querySelectorAll('#metric-controls [data-metric]').forEach(function (b) {
          b.setAttribute('aria-pressed', String(b === btn));
        });
        renderExplorer();
      });
    });

    document.getElementById('include-bad-secret').addEventListener('change', function (e) {
      state.includeBadSecret = e.target.checked;
      renderExplorer();
    });

    document.querySelectorAll('#suite-tabs [data-suite]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.suite = btn.getAttribute('data-suite');
        document.querySelectorAll('#suite-tabs [data-suite]').forEach(function (b) {
          b.setAttribute('aria-selected', String(b === btn));
        });
        populateTableFilters();
        renderTable();
      });
    });

    document.getElementById('filter-scenario').addEventListener('change', function (e) {
      state.filterScenario = e.target.value;
      renderTable();
    });
    document.getElementById('filter-vu').addEventListener('change', function (e) {
      state.filterVu = e.target.value;
      renderTable();
    });
    document.getElementById('filter-target').addEventListener('change', function (e) {
      state.filterTarget = e.target.value;
      renderTable();
    });

    document.querySelectorAll('#raw-table th.sortable').forEach(function (th) {
      th.addEventListener('click', function () {
        var key = th.getAttribute('data-sort');
        if (state.sortKey === key) {
          state.sortDir *= -1;
        } else {
          state.sortKey = key;
          state.sortDir = 1;
        }
        renderTable();
      });
    });

    var themeBtn = document.getElementById('theme-toggle');
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        var cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
        var next = cur === 'dark' ? 'light' : 'dark';
        if (window.HekateKeyState && typeof window.HekateKeyState.setTheme === 'function') {
          window.HekateKeyState.setTheme(next);
        } else {
          document.documentElement.setAttribute('data-theme', next);
          try {
            localStorage.setItem('hekatekey-theme', next);
            localStorage.setItem('hekatekey-site-mode', next);
          } catch (_) {}
        }
      });
    }

    var menuBtn = document.getElementById('mobile-menu-btn');
    var drawer = document.getElementById('mobile-drawer');
    if (menuBtn && drawer) {
      menuBtn.addEventListener('click', function () {
        var open = !drawer.hidden;
        drawer.hidden = open;
        menuBtn.setAttribute('aria-expanded', String(!open));
      });
    }
  }

  wireControls();
  renderExplorer();
  renderScalingCurves();
  renderPqcDeltas();
  populateTableFilters();
  renderTable();
})();
