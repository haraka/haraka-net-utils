import haraka_config from '@haraka/config'

/** @type {import('@haraka/config').Config} */
export let config = haraka_config

/**
 * Read settings from another Config, such as a test's module_config().
 * @param {import('@haraka/config').Config} cfg
 */
export function set_config(cfg) {
  config = cfg
}
