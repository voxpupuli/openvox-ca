// openvox-ca monitoring mixin.
//
// A monitoring-mixin (https://monitoring.mixins.dev/) bundling Prometheus
// alerting rules for the openvox-ca exporter. Import it from another repository
// with jsonnet-bundler and render the alerts with jsonnet — see README.md.
//
// Override anything in _config (see config.libsonnet) to tune selectors and
// thresholds, e.g.:
//
//   (import 'github.com/voxpupuli/vx-cadno/mixin/mixin.libsonnet') + {
//     _config+:: { vxCadnoSelector: 'job="pki/vx-cadno"' },
//   }
(import 'config.libsonnet') +
(import 'alerts.libsonnet')
