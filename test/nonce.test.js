const assert = require('assert');
const { createNonce } = require('../index.js');

describe('createNonce', function() {
    it('is at least 16 chars (Mozu.Login minimum) and unique per call', function() {
        const a = createNonce();
        assert.ok(a.length >= 16);
        assert.notStrictEqual(a, createNonce());
    });
});
