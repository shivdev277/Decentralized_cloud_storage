const SecureLockerAudit = artifacts.require("SecureLockerAudit");

module.exports = function (deployer) {
  deployer.deploy(SecureLockerAudit);
};
