/*
 * Copyright (c) 2016, Regents of the University of California
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * IOTAUTH_COPYRIGHT_VERSION_1
 */

 /**
 * Generator configuration files for Auth and entity
 * @author Hokeun Kim
 */

"use strict";

var fs = require('fs');
var JSON2 = require('JSON2');
var common = require('./common');
const execFileSync = require('child_process').execFileSync;

// get graph file
if (process.argv.length <= 2) {
    console.error('Graph file must be provided!');
    process.exit(1);
}
var graphFile = process.argv[2];
var graph = JSON.parse(fs.readFileSync(graphFile));
console.log(graph);
// Optionally read policy file
let policiesOverride = null;
const policyIdx = process.argv.indexOf("--policy");

if (policyIdx !== -1) {
    const policyFile = process.argv[policyIdx + 1];

    // assume user passes it correctly
    policiesOverride = JSON.parse(
        fs.readFileSync(policyFile, "utf8")
    );

    console.log("Loaded policies from:", policyFile);
}

// Optionally read physical challenges file
let challengesOverride = null;
const challengeIdx = process.argv.indexOf("--challenges");
if (challengeIdx !== -1) {
    const challengesFile = process.argv[challengeIdx + 1];
    challengesOverride = JSON.parse(fs.readFileSync(challengesFile, "utf8"));
    console.log("Loaded physical challenges from:", challengesFile);
}

// basic directories
const EXAMPLES_DIR = process.cwd() + '/';
process.chdir('..');
const PROJ_ROOT_DIR = process.cwd() + '/';
const AUTH_DATABASES_DIR = PROJ_ROOT_DIR + 'auth/databases/';
const AUTH_PROPERTIES_DIR = PROJ_ROOT_DIR + 'auth/properties/';

function getAuthConfigDir(authId) {
    return AUTH_DATABASES_DIR + 'auth' + authId + '/configs/';
}
var authList = graph.authList;
function createConfigDirs() {
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        fs.mkdirSync(getAuthConfigDir(auth.id), {recursive: true});
    }
}

// generate registered entity tables
function getRegisteredEntity(entity) {
    var registeredEntity = {
        Name: entity.name,
        Group: entity.group,
        DistProtocol: entity.distProtocol,
        UsePermanentDistKey: entity.usePermanentDistKey,
        MaxSessionKeysPerRequest: entity.maxSessionKeysPerRequest,
        DistKeyValidityPeriod: entity.distKeyValidityPeriod,
        DistCryptoSpec: entity.distributionCryptoSpec.cipher + ':' + entity.distributionCryptoSpec.mac,
        Active: true,
        BackupToAuthIDs: entity.backupToAuthIds,
        BackupFromAuthID: -1
    }

    if (entity.usePermanentDistKey == true) {
        registeredEntity.DistCipherKeyFilePath = 'entity_keys/'+ entity.credentialPrefix + 'CipherKey.key';
        registeredEntity.DistMacKeyFilePath = 'entity_keys/' + entity.credentialPrefix + 'MacKey.key';
    }
    else {
        registeredEntity.PublicKeyCryptoSpec = common.DEFAULT_SIGN;
        if (entity.diffieHellman != null) {
            registeredEntity.PublicKeyCryptoSpec += (':DH-' + entity.diffieHellman);
        }
        registeredEntity.PublicKeyFile = 'entity_certs/' + entity.credentialPrefix + 'Cert.pem';
    }
    // Store physical resources (sensors and actuators) as a JSON string if defined in graph
    if (entity.resources != null) {
        registeredEntity.Resources = JSON.stringify(entity.resources);
    }
    // Store the entity's server address, if it is a connectable server (e.g. a locker), so Auth
    // can hand it out as the target for a TCP handshake transport.
    if (entity.host != null && entity.port != null) {
        registeredEntity.Host = entity.host;
        registeredEntity.Port = entity.port;
    }
    return registeredEntity;
}
function generateRegisteredEntityTables() {
    var registeredEntityTables = {};
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        registeredEntityTables[auth.id] = [];
    }
    var assignments = graph.assignments;
    var entityList = graph.entityList;
    for (var i = 0; i < entityList.length; i++) {
        var entity = entityList[i];
        registeredEntityTables[assignments[entity.name]].push(getRegisteredEntity(entity));
    }
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        var configFilePath = getAuthConfigDir(auth.id) + 'Auth' + auth.id + 'RegisteredEntityTable.config';
        console.log('Writing Auth config to ' + configFilePath + ' ...');
        fs.writeFileSync(configFilePath, JSON2.stringify(registeredEntityTables[auth.id], null, '\t'), 'utf8');
    }
}

// generate filesharing info table
function getFilesharingInfo(entity) {
    if (entity.readerType == "group") {
        entity.reader = entity.group;
    }
    var filesharingInfo = {
        Reader: entity.reader,
        ReaderType: entity.readerType,
        Owner: entity.owner
    }
    return filesharingInfo;
}
function generateFileSharingInfoTables() {
    var filesharingInfoTables = {};
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        filesharingInfoTables[auth.id] = [];
    }
    var assignments = graph.assignments;
    var entityList = graph.filesharingLists;
    for (var i = 0; i < entityList.length; i++) {
        var entity = entityList[i];
        filesharingInfoTables[assignments[entity.reader]].push(getFilesharingInfo(entity));
    }
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        var configFilePath = getAuthConfigDir(auth.id) + 'Auth' + auth.id + 'FileSharingInfoTable.config';
        console.log('Writing Auth config to ' + configFilePath + ' ...');
        fs.writeFileSync(configFilePath, JSON2.stringify(filesharingInfoTables[auth.id], null, '\t'), 'utf8');
    }
}

// generate delegation grant policy table
function getPrivilegePolicy(entity){
    var privilegePolicy = {
        PrivilegeType: entity.privilegeType,
        PrivilegedGroup: entity.privilegedGroup,
        SubjectGroup: entity.subjectGroup,
        ObjectGroup: entity.objectGroup,
        Validity: entity.validity
    }
    return privilegePolicy;
}

function generateDelegationPrivilegeTables(){
    var delegationPolicyList = [];

    var privilegeList = graph.privilegeList;
    for (var i = 0; i < privilegeList.length; i++) {
        var privilegeListElement = privilegeList[i];
        delegationPolicyList.push(getPrivilegePolicy(privilegeListElement));
    }
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        var configFilePath = getAuthConfigDir(auth.id) + 'Auth' + auth.id + 'DelegationPrivilegeTable.config';
        console.log('Writing Auth config to ' + configFilePath + ' ...');
        fs.writeFileSync(configFilePath, JSON2.stringify(delegationPolicyList, null, '\t'), 'utf8');
    }
}

// generate client policy tables
function addServerClientPolicy(list, requestingGroup, target, absoluteValidity, relativeValidity, context) {
    const policy = {
        RequestingGroup: requestingGroup,
        TargetType: 'Group',
        Target: target,
        MaxNumSessionKeyOwners: 2,
        SessionCryptoSpec: common.DEFAULT_CIPHER + ':' + common.DEFAULT_MAC,
        AbsoluteValidity: absoluteValidity,
        RelativeValidity: relativeValidity,
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    };
    list.push(policy);
}
function addPubSubPolicy(list, requestingGroup, isPub, context) {
    list.push({
        RequestingGroup: requestingGroup,
        TargetType: isPub ? 'PubTopic' : 'SubTopic',
        Target: 'Ptopic',
        MaxNumSessionKeyOwners: 64,
        SessionCryptoSpec: common.DEFAULT_CIPHER + ':' + common.DEFAULT_MAC,
        AbsoluteValidity: '6*hour',
        RelativeValidity: '3*hour',
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    });
}
// Add policy for upload and download files
function addUploadDownloadlPolicy(list, requestingGroup, target, context) {
    list.push({
        RequestingGroup: requestingGroup,
        TargetType: 'FileSharing',
        Target: target,
        MaxNumSessionKeyOwners: 10,
        SessionCryptoSpec: common.DEFAULT_CIPHER + ':' + common.DEFAULT_MAC,
        AbsoluteValidity: '365*day',
        RelativeValidity: '365*day',
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    });
}
// generate client policy tables
function addComputeCompactionCTRPolicy(list, requestingGroup, target, absoluteValidity, relativeValidity, context) {
    list.push({
        RequestingGroup: requestingGroup,
        TargetType: 'Group',
        Target: target,
        MaxNumSessionKeyOwners: 2,
        SessionCryptoSpec: 'AES-128-CTR:SHA256',
        AbsoluteValidity: absoluteValidity,
        RelativeValidity: relativeValidity,
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    });
    list.push({
        RequestingGroup: target,
        TargetType: 'Group',
        Target: requestingGroup,
        MaxNumSessionKeyOwners: 2,
        SessionCryptoSpec: 'AES-128-CTR:SHA256',
        AbsoluteValidity: absoluteValidity,
        RelativeValidity: relativeValidity,
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    });
}

// generate client policy tables
function addComputeCompactionGCMPolicy(list, requestingGroup, target, absoluteValidity, relativeValidity, context) {
    list.push({
        RequestingGroup: requestingGroup,
        TargetType: 'Group',
        Target: target,
        MaxNumSessionKeyOwners: 2,
        SessionCryptoSpec: 'AES-128-GCM:SHA256',
        AbsoluteValidity: absoluteValidity,
        RelativeValidity: relativeValidity,
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    });
    list.push({
        RequestingGroup: target,
        TargetType: 'Group',
        Target: requestingGroup,
        MaxNumSessionKeyOwners: 2,
        SessionCryptoSpec: 'AES-128-GCM:SHA256',
        AbsoluteValidity: absoluteValidity,
        RelativeValidity: relativeValidity,
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    });
}

// generate client policy tables
function addComputeCompactionCBCPolicy(list, requestingGroup, target, absoluteValidity, relativeValidity, context) {
    list.push({
        RequestingGroup: requestingGroup,
        TargetType: 'Group',
        Target: target,
        MaxNumSessionKeyOwners: 2,
        SessionCryptoSpec: 'AES-128-CBC:SHA256',
        AbsoluteValidity: absoluteValidity,
        RelativeValidity: relativeValidity,
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    });
    list.push({
        RequestingGroup: target,
        TargetType: 'Group',
        Target: requestingGroup,
        MaxNumSessionKeyOwners: 2,
        SessionCryptoSpec: 'AES-128-CBC:SHA256',
        AbsoluteValidity: absoluteValidity,
        RelativeValidity: relativeValidity,
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    });
}
function addDelegationPolicy(list, requestingGroup, target, absoluteValidity, relativeValidity, context) {
    list.push({
        RequestingGroup: requestingGroup,
        TargetType: 'Delegation',
        Target: target,
        MaxNumSessionKeyOwners: 2,
        SessionCryptoSpec: common.DEFAULT_CIPHER + ':' + common.DEFAULT_MAC,
        AbsoluteValidity: absoluteValidity,
        RelativeValidity: relativeValidity,
        Expiration: "Infinity",
        IsDelegated: 0,
        Context: context !== undefined ? context : null
    });
}

// A policy's Context or Challenges, given as a JSON object or as a string holding one.
function policyJsonObject(policy, key) {
    var value = typeof policy[key] === 'string' ? JSON.parse(policy[key]) : policy[key];
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        throw new Error(key + ' of the policy for ' + policy.RequestingGroup + ' -> ' + policy.Target
            + ' must be a JSON object');
    }
    return value;
}

// A policy file lists a policy's physical presence checks under Challenges, but Auth reads them
// from the policy's Context. Move them there, keeping any Context the policy already has.
function mergeChallengesIntoContext(policy) {
    if (policy.Challenges == null) return;
    var challenges = policyJsonObject(policy, 'Challenges');
    var context = policy.Context == null || policy.Context === '' ? {} : policyJsonObject(policy, 'Context');
    for (var key in challenges) {
        if (Object.prototype.hasOwnProperty.call(context, key)) {
            throw new Error('The policy for ' + policy.RequestingGroup + ' -> ' + policy.Target
                + ' sets ' + key + ' in both Context and Challenges');
        }
        context[key] = challenges[key];
    }
    policy.Context = JSON.stringify(context);
    delete policy.Challenges;
}

function generateCommunicationPolicyTables() {
    var policyList = [];
    if (policiesOverride) {
        policyList.push(...policiesOverride);
    } else if (graph.commPolicies) {
        policyList.push(...graph.commPolicies);
    } else {
        addServerClientPolicy(policyList, 'Clients', 'Servers', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'PtClients', 'Servers', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'Clients', 'PtServers', '1*hour', '20*sec');
        addServerClientPolicy(policyList, 'PtClients', 'PtServers', '2*hour', '20*sec');
        addPubSubPolicy(policyList, 'Clients', true);
        addPubSubPolicy(policyList, 'Servers', true);
        addPubSubPolicy(policyList, 'Clients', false);
        addPubSubPolicy(policyList, 'Servers', false);
        addPubSubPolicy(policyList, 'PtPublishers', true);
        addPubSubPolicy(policyList, 'PtSubscribers', false);
        addUploadDownloadlPolicy(policyList,'TeamA','TeamB');
        addUploadDownloadlPolicy(policyList,'TeamB','TeamC');
        addUploadDownloadlPolicy(policyList,'TeamC','TeamE');
        addServerClientPolicy(policyList, 'TeamA', 'Servers', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'TeamA', 'FileManager', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'TeamB', 'FileManager', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'TeamC', 'FileManager', '1*day', '2*hour');
        addComputeCompactionCTRPolicy(policyList, 'ComputeNodesCTR', 'CompactionNodesCTR', '1*day', '2*hour');
        addComputeCompactionGCMPolicy(policyList, 'ComputeNodesGCM', 'CompactionNodesGCM', '1*day', '2*hour');
        addComputeCompactionCBCPolicy(policyList, 'ComputeNodesCBC', 'CompactionNodesCBC', '1*day', '2*hour');
        addDelegationPolicy(policyList, 'Users', 'HighTrustAgents,Website', '1*day', '2*hour');
        addDelegationPolicy(policyList, 'Users', 'MediumTrustAgents,Website', '1*day', '1*hour');
        addDelegationPolicy(policyList, 'Users', 'LowTrustAgents,Website', '1*day', '300*sec');
        addServerClientPolicy(policyList, 'Users', 'ResourceA', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'Users', 'ResourceB', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'Users', 'ResourceC', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'Node0', 'ResourceA', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'Node0', 'ResourceB', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'Node0', 'ResourceC', '1*day', '2*hour');
        addServerClientPolicy(policyList, 'Node0', 'ResourceD', '1*day', '2*hour');
    }
    for (var i = 0; i < policyList.length; i++) {
        mergeChallengesIntoContext(policyList[i]);
    }
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        var configFilePath = getAuthConfigDir(auth.id) + 'Auth' + auth.id + 'CommunicationPolicyTable.config';
        console.log('Writing Auth config to ' + configFilePath + ' ...');
        fs.writeFileSync(configFilePath, JSON2.stringify(policyList, null, '\t'), 'utf8');
    }
}

function generatePhysicalChallengeTables() {
    if (!challengesOverride) return;
    let challengeList = challengesOverride.checks || challengesOverride;
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        var configFilePath = getAuthConfigDir(auth.id) + 'Auth' + auth.id + 'PhysicalChallengeTable.config';
        console.log('Writing Auth config to ' + configFilePath + ' ...');
        fs.writeFileSync(configFilePath, JSON2.stringify(challengeList, null, '\t'), 'utf8');
    }
}

// generate trusted Auth tables
function getTrustedAuth(auth) {
    return {
        ID: auth.id, Host: auth.authHost, EntityHost: auth.entityHost, Port: auth.authPort,
        InternetCertificatePath: 'trusted_auth_certs/Auth' + auth.id + 'InternetCert.pem',
        EntityCertificatePath: 'trusted_auth_certs/Auth' + auth.id + 'EntityCert.pem',
        HeartbeatPeriod: -1,
        FailureThreshold: -1
    }
}
function generateTrustedAuthTables() {
    var trustedAuthTables = {};
    var auths = {};
    var authTrusts = graph.authTrusts;
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        trustedAuthTables[auth.id] = [];
        auths[auth.id] = auth;
    }
    for (var i = 0; i < authTrusts.length; i++) {
        var authTrust = authTrusts[i];
        trustedAuthTables[authTrust.id1].push(getTrustedAuth(auths[authTrust.id2]));
        trustedAuthTables[authTrust.id2].push(getTrustedAuth(auths[authTrust.id1]));
    }
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        var configFilePath = getAuthConfigDir(auth.id) + 'Auth' + auth.id + 'TrustedAuthTable.config';
        console.log('Writing Auth config to ' + configFilePath + ' ...');
        fs.writeFileSync(configFilePath, JSON2.stringify(trustedAuthTables[auth.id], null, '\t'), 'utf8');
    }
}

// generate properties files
function generatePropertiesFiles() {
    for (var i = 0; i < authList.length; i++) {
        var auth = authList[i];
        var authDBDir = '../databases/auth' + auth.id;
        var authKeystorePrefix = authDBDir + '/my_keystores/Auth' + auth.id;
        var properties = {
            'auth_id': auth.id,
            'host_name': '0.0.0.0',
            'entity_tcp_port': auth.tcpPort,
            'entity_tcp_port_timeout': 20000,
            'entity_udp_port': auth.udpPort,
            'entity_udp_port_timeout': 20000,
            'trusted_auth_port': auth.authPort,
            'trusted_auth_port_idle_timeout': 600000,
            'contextual_callback_port': auth.callbackPort,
            'contextual_callback_port_idle_timeout': 20000,
            'contextual_callback_enabled': auth.contextualCallbackEnabled,
            'entity_key_store_path': authKeystorePrefix + 'Entity.pfx',
            'internet_key_store_path': authKeystorePrefix + 'Internet.pfx',
            'database_key_store_path': authKeystorePrefix + 'Database.pfx',
            'database_encryption_key_path': authKeystorePrefix + 'Database.bin',
            'trusted_ca_cert_paths': '../credentials/ca/CACert.pem',
            'auth_database_dir': authDBDir,
            'auth_db_protection_method': auth.dbProtectionMethod,
            // currently default is true, set false only when this is given by the graph file
            'backup_enabled': (auth.backupEnabled != null && !auth.backupEnabled) ? false : true,
            // Bluetooth is turned off by default.
            'bluetooth_enabled': false,
            // currently default is false
            'qps_throttling_enabled': auth.capacityQpsLimit == null ? false : true,
            'qps_limit': auth.capacityQpsLimit == null ? 10 : auth.capacityQpsLimit/60.0,
            'qps_calculation_bucket_size_in_sec': 60,
            'cleanup_cycle_in_ms': 2*60*1000 // 1 hour 60*60*1000
        };
        var strProperties = '';
        for (var key in properties) {
            strProperties += (key + '=' + properties[key] + '\n');
        }
        var propertiesFilePath = AUTH_PROPERTIES_DIR + 'exampleAuth' + auth.id + '.properties';
        console.log('Writing Auth properties to ' + propertiesFilePath + ' ...');
        fs.writeFileSync(propertiesFilePath, strProperties, 'utf8');
    }
}
// generate configs
createConfigDirs();
generateRegisteredEntityTables();
generateCommunicationPolicyTables();
generateTrustedAuthTables();
generatePropertiesFiles();
generateFileSharingInfoTables();
generateDelegationPrivilegeTables();
generatePhysicalChallengeTables();
