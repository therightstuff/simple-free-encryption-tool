const { suites } = require('./suites');
const rsa = require('./security.rsa');
const providers = require('./providers');
const keyStore = require('./keys');
const recipient = require('./recipient');
const signatures = require('./signatures');
const migration = require('./migration');

module.exports = function library(node) {
    function createClient({ providers: extras = [] } = {}) {
        const { resolve, capabilities } = providers(extras, node);
        const { keys, read } = keyStore(resolve);
        const client = {
            aes: require('./security.aes'),
            md5: require('./security.md5'),
            rsa: rsa.createRsa(),
            sha256: require('./security.sha256'),
            utils: require('./utils'),
            keys,
            capabilities,
            signatures: signatures(read, resolve),
            ...recipient(read, resolve)
        };
        client.migration = migration(client);
        return Object.defineProperty(client, 'suites', { value: suites, enumerable: true });
    }
    return Object.assign(createClient(), { createClient });
};
