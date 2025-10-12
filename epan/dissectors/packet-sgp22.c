/* Do not modify this file. Changes will be overwritten.                      */
/* Generated automatically by the ASN.1 to Wireshark dissector compiler       */
/* packet-sgp22.c                                                             */
/* asn2wrs.py -b -C -q -L -p sgp22 -c ./sgp22.cnf -s ./packet-sgp22-template -D . -O ../.. PEDefinitions.asn RSPDefinitions.asn */

/* packet-sgp22.c
 * Routines for SGP.22 packet dissection.
 *
 * Copyright 2025, Stig Bjorlykke <stig@bjorlykke.org>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/oids.h>

#include "packet-ber.h"
#include "packet-media-type.h"
#include "packet-pkix1explicit.h"
#include "packet-pkix1implicit.h"
#include "packet-sgp22.h"

#define PNAME  "SGP.22 GSMA Remote SIM Provisioning (RSP)"
#define PSNAME "SGP.22"
#define PFNAME "sgp22"

void proto_register_sgp22(void);
void proto_reg_handoff_sgp22(void);

static int proto_sgp22;
static int hf_sgp22_PermittedEins_PDU;            /* PermittedEins */
static int hf_sgp22_BoundProfilePackage_PDU;      /* BoundProfilePackage */
static int hf_sgp22_ProfileInstallationResult_PDU;  /* ProfileInstallationResult */
static int hf_sgp22_LoadRpmPackageResult_PDU;     /* LoadRpmPackageResult */
static int hf_sgp22_EUICCInfo1_PDU;               /* EUICCInfo1 */
static int hf_sgp22_EUICCInfo2_PDU;               /* EUICCInfo2 */
static int hf_sgp22_UpdateMetadataRequest_PDU;    /* UpdateMetadataRequest */
static int hf_sgp22_InitialiseSecureChannelRequest_PDU;  /* InitialiseSecureChannelRequest */
static int hf_sgp22_ConfigureISDPRequest_PDU;     /* ConfigureISDPRequest */
static int hf_sgp22_StoreMetadataRequest_PDU;     /* StoreMetadataRequest */
static int hf_sgp22_ReplaceSessionKeysRequest_PDU;  /* ReplaceSessionKeysRequest */
static int hf_sgp22_ISDRProprietaryApplicationTemplate_PDU;  /* ISDRProprietaryApplicationTemplate */
static int hf_sgp22_LpaeActivationRequest_PDU;    /* LpaeActivationRequest */
static int hf_sgp22_LpaeActivationResponse_PDU;   /* LpaeActivationResponse */
static int hf_sgp22_EuiccConfiguredDataRequest_PDU;  /* EuiccConfiguredDataRequest */
static int hf_sgp22_EuiccConfiguredDataResponse_PDU;  /* EuiccConfiguredDataResponse */
static int hf_sgp22_SetDefaultDpAddressRequest_PDU;  /* SetDefaultDpAddressRequest */
static int hf_sgp22_SetDefaultDpAddressResponse_PDU;  /* SetDefaultDpAddressResponse */
static int hf_sgp22_PrepareDownloadRequest_PDU;   /* PrepareDownloadRequest */
static int hf_sgp22_PrepareDownloadResponse_PDU;  /* PrepareDownloadResponse */
static int hf_sgp22_GetEuiccChallengeRequest_PDU;  /* GetEuiccChallengeRequest */
static int hf_sgp22_GetEuiccChallengeResponse_PDU;  /* GetEuiccChallengeResponse */
static int hf_sgp22_GetEuiccInfo1Request_PDU;     /* GetEuiccInfo1Request */
static int hf_sgp22_GetEuiccInfo2Request_PDU;     /* GetEuiccInfo2Request */
static int hf_sgp22_ListNotificationRequest_PDU;  /* ListNotificationRequest */
static int hf_sgp22_ListNotificationResponse_PDU;  /* ListNotificationResponse */
static int hf_sgp22_NotificationMetadata_PDU;     /* NotificationMetadata */
static int hf_sgp22_RetrieveNotificationsListRequest_PDU;  /* RetrieveNotificationsListRequest */
static int hf_sgp22_RetrieveNotificationsListResponse_PDU;  /* RetrieveNotificationsListResponse */
static int hf_sgp22_NotificationSentRequest_PDU;  /* NotificationSentRequest */
static int hf_sgp22_NotificationSentResponse_PDU;  /* NotificationSentResponse */
static int hf_sgp22_AuthenticateServerRequest_PDU;  /* AuthenticateServerRequest */
static int hf_sgp22_AuthenticateServerResponse_PDU;  /* AuthenticateServerResponse */
static int hf_sgp22_CancelSessionRequest_PDU;     /* CancelSessionRequest */
static int hf_sgp22_CancelSessionResponse_PDU;    /* CancelSessionResponse */
static int hf_sgp22_ProfileInfoListRequest_PDU;   /* ProfileInfoListRequest */
static int hf_sgp22_ProfileInfoListResponse_PDU;  /* ProfileInfoListResponse */
static int hf_sgp22_ProfileInfo_PDU;              /* ProfileInfo */
static int hf_sgp22_EnableProfileRequest_PDU;     /* EnableProfileRequest */
static int hf_sgp22_EnableProfileResponse_PDU;    /* EnableProfileResponse */
static int hf_sgp22_DisableProfileRequest_PDU;    /* DisableProfileRequest */
static int hf_sgp22_DisableProfileResponse_PDU;   /* DisableProfileResponse */
static int hf_sgp22_DeleteProfileRequest_PDU;     /* DeleteProfileRequest */
static int hf_sgp22_DeleteProfileResponse_PDU;    /* DeleteProfileResponse */
static int hf_sgp22_EuiccMemoryResetRequest_PDU;  /* EuiccMemoryResetRequest */
static int hf_sgp22_EuiccMemoryResetResponse_PDU;  /* EuiccMemoryResetResponse */
static int hf_sgp22_GetEuiccDataRequest_PDU;      /* GetEuiccDataRequest */
static int hf_sgp22_GetEuiccDataResponse_PDU;     /* GetEuiccDataResponse */
static int hf_sgp22_SetNicknameRequest_PDU;       /* SetNicknameRequest */
static int hf_sgp22_SetNicknameResponse_PDU;      /* SetNicknameResponse */
static int hf_sgp22_GetRatRequest_PDU;            /* GetRatRequest */
static int hf_sgp22_GetRatResponse_PDU;           /* GetRatResponse */
static int hf_sgp22_AlertData_PDU;                /* AlertData */
static int hf_sgp22_VerifySmdsResponseRequest_PDU;  /* VerifySmdsResponseRequest */
static int hf_sgp22_VerifySmdsResponseResponse_PDU;  /* VerifySmdsResponseResponse */
static int hf_sgp22_LoadRpmPackageRequest_PDU;    /* LoadRpmPackageRequest */
static int hf_sgp22_PrepareDeviceChangeRequest_PDU;  /* PrepareDeviceChangeRequest */
static int hf_sgp22_VerifyDeviceChangeRequest_PDU;  /* VerifyDeviceChangeRequest */
static int hf_sgp22_VerifyDeviceChangeResponse_PDU;  /* VerifyDeviceChangeResponse */
static int hf_sgp22_VerifySmdpResponseRequest_PDU;  /* VerifySmdpResponseRequest */
static int hf_sgp22_VerifySmdpResponseResponse_PDU;  /* VerifySmdpResponseResponse */
static int hf_sgp22_VerifyProfileRecoveryRequest_PDU;  /* VerifyProfileRecoveryRequest */
static int hf_sgp22_VerifyProfileRecoveryResponse_PDU;  /* VerifyProfileRecoveryResponse */
static int hf_sgp22_E4ERequest_PDU;               /* E4ERequest */
static int hf_sgp22_E4EResponse_PDU;              /* E4EResponse */
static int hf_sgp22_RemoteProfileProvisioningRequest_PDU;  /* RemoteProfileProvisioningRequest */
static int hf_sgp22_RemoteProfileProvisioningResponse_PDU;  /* RemoteProfileProvisioningResponse */
static int hf_sgp22_InitiateAuthenticationRequest_PDU;  /* InitiateAuthenticationRequest */
static int hf_sgp22_InitiateAuthenticationResponse_PDU;  /* InitiateAuthenticationResponse */
static int hf_sgp22_AuthenticateClientRequest_PDU;  /* AuthenticateClientRequest */
static int hf_sgp22_AuthenticateClientResponseEs9_PDU;  /* AuthenticateClientResponseEs9 */
static int hf_sgp22_GetBoundProfilePackageRequest_PDU;  /* GetBoundProfilePackageRequest */
static int hf_sgp22_GetBoundProfilePackageResponse_PDU;  /* GetBoundProfilePackageResponse */
static int hf_sgp22_HandleNotification_PDU;       /* HandleNotification */
static int hf_sgp22_AuthenticateClientResponseEs11_PDU;  /* AuthenticateClientResponseEs11 */
static int hf_sgp22_CheckEventRequest_PDU;        /* CheckEventRequest */
static int hf_sgp22_CheckEventResponse_PDU;       /* CheckEventResponse */
static int hf_sgp22_ConfirmDeviceChangeRequest_PDU;  /* ConfirmDeviceChangeRequest */
static int hf_sgp22_ConfirmDeviceChangeResponse_PDU;  /* ConfirmDeviceChangeResponse */
static int hf_sgp22_PermittedEins_item;           /* PrintableString */
static int hf_sgp22_mccMnc;                       /* OCTET_STRING_SIZE_3 */
static int hf_sgp22_gid1;                         /* OCTET_STRING */
static int hf_sgp22_gid2;                         /* OCTET_STRING */
static int hf_sgp22_managingDpList;               /* T_managingDpList */
static int hf_sgp22_managingDpList_item;          /* T_managingDpList_item */
static int hf_sgp22_managingDpOid;                /* OBJECT_IDENTIFIER */
static int hf_sgp22_rpmType;                      /* RpmType */
static int hf_sgp22_tagList;                      /* OCTET_STRING */
static int hf_sgp22_pollingAddress;               /* UTF8String */
static int hf_sgp22_allowedCiPKId;                /* SubjectKeyIdentifier */
static int hf_sgp22_profileOwnerOid;              /* OBJECT_IDENTIFIER */
static int hf_sgp22_languageTag;                  /* UTF8String */
static int hf_sgp22_message;                      /* UTF8String */
static int hf_sgp22_pcmpAddress;                  /* UTF8String */
static int hf_sgp22_dpiEnable;                    /* UTF8String */
static int hf_sgp22_triggerLprOnEnableProfile;    /* NULL */
static int hf_sgp22_CertificateChain_item;        /* Certificate */
static int hf_sgp22_enterpriseOid;                /* OBJECT_IDENTIFIER */
static int hf_sgp22_enterpriseName;               /* UTF8String_SIZE_0_64 */
static int hf_sgp22_enterpriseRules;              /* T_enterpriseRules */
static int hf_sgp22_enterpriseRuleBits;           /* T_enterpriseRuleBits */
static int hf_sgp22_numberOfNonEnterpriseProfiles;  /* INTEGER */
static int hf_sgp22_VendorSpecificExtension_item;  /* VendorSpecificExtension_item */
static int hf_sgp22_vendorOid;                    /* T_vendorOid */
static int hf_sgp22_vendorSpecificData;           /* T_vendorSpecificData */
static int hf_sgp22_requestToDp;                  /* T_requestToDp */
static int hf_sgp22_smdpAddressForDc;             /* UTF8String */
static int hf_sgp22_eidRequired;                  /* NULL */
static int hf_sgp22_tacRequired;                  /* NULL */
static int hf_sgp22_usingStoredAc;                /* T_usingStoredAc */
static int hf_sgp22_activationCodeForDc;          /* UTF8String_SIZE_0_255 */
static int hf_sgp22_deleteOldProfile;             /* NULL */
static int hf_sgp22_initialiseSecureChannelRequest;  /* InitialiseSecureChannelRequest */
static int hf_sgp22_firstSequenceOf87;            /* T_firstSequenceOf87 */
static int hf_sgp22_firstSequenceOf87_item;       /* OCTET_STRING */
static int hf_sgp22_sequenceOf88;                 /* T_sequenceOf88 */
static int hf_sgp22_sequenceOf88_item;            /* OCTET_STRING */
static int hf_sgp22_secondSequenceOf87;           /* T_secondSequenceOf87 */
static int hf_sgp22_secondSequenceOf87_item;      /* OCTET_STRING */
static int hf_sgp22_sequenceOf86;                 /* T_sequenceOf86 */
static int hf_sgp22_sequenceOf86_item;            /* OCTET_STRING */
static int hf_sgp22_profileInstallationResultData;  /* ProfileInstallationResultData */
static int hf_sgp22_euiccSignPIR;                 /* EuiccSign */
static int hf_sgp22_transactionId;                /* TransactionId */
static int hf_sgp22_notificationMetadata;         /* NotificationMetadata */
static int hf_sgp22_smdpOid;                      /* OBJECT_IDENTIFIER */
static int hf_sgp22_finalResult;                  /* T_finalResult */
static int hf_sgp22_successResult;                /* SuccessResult */
static int hf_sgp22_errorResult;                  /* ErrorResult */
static int hf_sgp22_aid;                          /* OCTET_STRING_SIZE_5_16 */
static int hf_sgp22_ppiResponse;                  /* OCTET_STRING */
static int hf_sgp22_bppCommandId;                 /* BppCommandId */
static int hf_sgp22_errorReason;                  /* ErrorReason */
static int hf_sgp22_RpmPackage_item;              /* RpmCommand */
static int hf_sgp22_continueOnFailure;            /* NULL */
static int hf_sgp22_rpmCommandDetails;            /* T_rpmCommandDetails */
static int hf_sgp22_enable;                       /* T_enable */
static int hf_sgp22_iccid;                        /* Iccid */
static int hf_sgp22_disable;                      /* T_disable */
static int hf_sgp22_delete;                       /* T_delete */
static int hf_sgp22_listProfileInfo;              /* ListProfileInfo */
static int hf_sgp22_updateMetadata;               /* T_updateMetadata */
static int hf_sgp22_updateMetadataRequest;        /* UpdateMetadataRequest */
static int hf_sgp22_contactPcmp;                  /* T_contactPcmp */
static int hf_sgp22_dpiRpm;                       /* UTF8String */
static int hf_sgp22_loadRpmPackageResultSigned;   /* LoadRpmPackageResultSigned */
static int hf_sgp22_loadRpmPackageResultNotSigned;  /* LoadRpmPackageResultNotSigned */
static int hf_sgp22_loadRpmPackageResultDataSigned;  /* LoadRpmPackageResultDataSigned */
static int hf_sgp22_euiccSignRPR;                 /* EuiccSign */
static int hf_sgp22_finalResult_01;               /* T_finalResult_01 */
static int hf_sgp22_rpmPackageExecutionResult;    /* SEQUENCE_OF_RpmCommandResult */
static int hf_sgp22_rpmPackageExecutionResult_item;  /* RpmCommandResult */
static int hf_sgp22_loadRpmPackageErrorCodeSigned;  /* LoadRpmPackageErrorCodeSigned */
static int hf_sgp22_rpmCommandResultData;         /* T_rpmCommandResultData */
static int hf_sgp22_enableResult;                 /* EnableProfileResponse */
static int hf_sgp22_disableResult;                /* DisableProfileResponse */
static int hf_sgp22_deleteResult;                 /* DeleteProfileResponse */
static int hf_sgp22_listProfileInfoResult;        /* ProfileInfoListResponse */
static int hf_sgp22_updateMetadataResult;         /* UpdateMetadataResponse */
static int hf_sgp22_contactPcmpResult;            /* ContactPcmpResponse */
static int hf_sgp22_rpmProcessingTerminated;      /* T_rpmProcessingTerminated */
static int hf_sgp22_contactPcmpResponseOk;        /* T_contactPcmpResponseOk */
static int hf_sgp22_contactPcmpResponseError;     /* T_contactPcmpResponseError */
static int hf_sgp22_loadRpmPackageErrorCodeNotSigned;  /* LoadRpmPackageErrorCodeNotSigned */
static int hf_sgp22_euiccNotificationSignature;   /* EuiccSign */
static int hf_sgp22_tac;                          /* Octet4 */
static int hf_sgp22_deviceCapabilities;           /* DeviceCapabilities */
static int hf_sgp22_imei;                         /* Octet8 */
static int hf_sgp22_preferredLanguages;           /* T_preferredLanguages */
static int hf_sgp22_preferredLanguages_item;      /* UTF8String */
static int hf_sgp22_deviceTestMode;               /* NULL */
static int hf_sgp22_lpaRspCapability;             /* LpaRspCapability */
static int hf_sgp22_gsmSupportedRelease;          /* VersionType */
static int hf_sgp22_utranSupportedRelease;        /* VersionType */
static int hf_sgp22_cdma2000onexSupportedRelease;  /* VersionType */
static int hf_sgp22_cdma2000hrpdSupportedRelease;  /* VersionType */
static int hf_sgp22_cdma2000ehrpdSupportedRelease;  /* VersionType */
static int hf_sgp22_eutranEpcSupportedRelease;    /* VersionType */
static int hf_sgp22_contactlessSupportedRelease;  /* VersionType */
static int hf_sgp22_rspCrlSupportedVersion;       /* VersionType */
static int hf_sgp22_nrEpcSupportedRelease;        /* VersionType */
static int hf_sgp22_nr5gcSupportedRelease;        /* VersionType */
static int hf_sgp22_eutran5gcSupportedRelease;    /* VersionType */
static int hf_sgp22_lpaSvn;                       /* VersionType */
static int hf_sgp22_catSupportedClasses;          /* CatSupportedClasses */
static int hf_sgp22_euiccFormFactorType;          /* EuiccFormFactorType */
static int hf_sgp22_deviceAdditionalFeatureSupport;  /* DeviceAdditionalFeatureSupport */
static int hf_sgp22_naiSupport;                   /* VersionType */
static int hf_sgp22_lowestSvn;                    /* VersionType */
static int hf_sgp22_euiccCiPKIdListForVerification;  /* SEQUENCE_OF_SubjectKeyIdentifier */
static int hf_sgp22_euiccCiPKIdListForVerification_item;  /* SubjectKeyIdentifier */
static int hf_sgp22_euiccCiPKIdListForSigning;    /* SEQUENCE_OF_SubjectKeyIdentifier */
static int hf_sgp22_euiccCiPKIdListForSigning_item;  /* SubjectKeyIdentifier */
static int hf_sgp22_euiccCiPKIdListForSigningV3;  /* SEQUENCE_OF_SubjectKeyIdentifier */
static int hf_sgp22_euiccCiPKIdListForSigningV3_item;  /* SubjectKeyIdentifier */
static int hf_sgp22_euiccRspCapability;           /* EuiccRspCapability */
static int hf_sgp22_highestSvn;                   /* VersionType */
static int hf_sgp22_baseProfilePackageVersion;    /* VersionType */
static int hf_sgp22_euiccFirmwareVersion;         /* VersionType */
static int hf_sgp22_extCardResource;              /* OCTET_STRING */
static int hf_sgp22_uiccCapability;               /* UICCCapability */
static int hf_sgp22_ts102241Version;              /* VersionType */
static int hf_sgp22_globalplatformVersion;        /* VersionType */
static int hf_sgp22_euiccCategory;                /* T_euiccCategory */
static int hf_sgp22_forbiddenProfilePolicyRules;  /* PprIds */
static int hf_sgp22_ppVersion;                    /* VersionType */
static int hf_sgp22_sasAcreditationNumber;        /* UTF8String_SIZE_0_64 */
static int hf_sgp22_certificationDataObject;      /* CertificationDataObject */
static int hf_sgp22_treProperties;                /* T_treProperties */
static int hf_sgp22_treProductReference;          /* UTF8String */
static int hf_sgp22_additionalProfilePackageVersions;  /* SEQUENCE_OF_VersionType */
static int hf_sgp22_additionalProfilePackageVersions_item;  /* VersionType */
static int hf_sgp22_lpaMode;                      /* LpaMode */
static int hf_sgp22_additionalEuiccInfo;          /* OCTET_STRING_SIZE_0_32 */
static int hf_sgp22_iotSpecificInfo;              /* IoTSpecificInfo */
static int hf_sgp22_platformLabel;                /* UTF8String */
static int hf_sgp22_discoveryBaseURL;             /* UTF8String */
static int hf_sgp22_serviceProviderName;          /* UTF8String_SIZE_0_32 */
static int hf_sgp22_profileName;                  /* UTF8String_SIZE_0_64 */
static int hf_sgp22_iconType;                     /* IconType */
static int hf_sgp22_icon;                         /* OCTET_STRING_SIZE_0_1024 */
static int hf_sgp22_profilePolicyRules;           /* PprIds */
static int hf_sgp22_serviceSpecificDataStoredInEuicc;  /* VendorSpecificExtension */
static int hf_sgp22_notificationConfigurationInfo;  /* SEQUENCE_OF_NotificationConfigurationInformation */
static int hf_sgp22_notificationConfigurationInfo_item;  /* NotificationConfigurationInformation */
static int hf_sgp22_tagsForDeletion;              /* OCTET_STRING */
static int hf_sgp22_rpmConfiguration;             /* RpmConfiguration */
static int hf_sgp22_hriServerAddress;             /* UTF8String */
static int hf_sgp22_lprConfiguration;             /* LprConfiguration */
static int hf_sgp22_enterpriseConfiguration;      /* EnterpriseConfiguration */
static int hf_sgp22_deviceChangeConfiguration;    /* DeviceChangeConfiguration */
static int hf_sgp22_remoteOpId;                   /* RemoteOpId */
static int hf_sgp22_controlRefTemplate;           /* ControlRefTemplate */
static int hf_sgp22_smdpOtpk;                     /* OCTET_STRING */
static int hf_sgp22_smdpSign;                     /* OCTET_STRING */
static int hf_sgp22_keyType;                      /* Octet1 */
static int hf_sgp22_keyLen;                       /* Octet1 */
static int hf_sgp22_hostId;                       /* OctetTo16 */
static int hf_sgp22_dpProprietaryData;            /* DpProprietaryData */
static int hf_sgp22_dpOid;                        /* OBJECT_IDENTIFIER */
static int hf_sgp22_profileClass;                 /* ProfileClass */
static int hf_sgp22_profileOwner;                 /* OperatorId */
static int hf_sgp22_serviceSpecificDataNotStoredInEuicc;  /* VendorSpecificExtension */
static int hf_sgp22_serviceProviderMessage;       /* LocalisedTextMessage */
static int hf_sgp22_serviceDescription;           /* ServiceDescription */
static int hf_sgp22_estimatedProfileSize;         /* INTEGER */
static int hf_sgp22_profileManagementOperation;   /* NotificationEvent */
static int hf_sgp22_notificationAddress;          /* UTF8String */
static int hf_sgp22_initialMacChainingValue;      /* OCTET_STRING */
static int hf_sgp22_ppkEnc;                       /* OCTET_STRING */
static int hf_sgp22_ppkCmac;                      /* OCTET_STRING */
static int hf_sgp22_euiccConfiguration;           /* T_euiccConfiguration */
static int hf_sgp22_lpaeOption;                   /* T_lpaeOption */
static int hf_sgp22_lpaeActivationResult;         /* T_lpaeActivationResult */
static int hf_sgp22_defaultDpAddress;             /* UTF8String */
static int hf_sgp22_rootDsAddress;                /* UTF8String */
static int hf_sgp22_additionalRootDsAddresses;    /* T_additionalRootDsAddresses */
static int hf_sgp22_additionalRootDsAddresses_item;  /* UTF8String */
static int hf_sgp22_ciList;                       /* T_ciList */
static int hf_sgp22_ciList_item;                  /* T_ciList_item */
static int hf_sgp22_ciPKId;                       /* SubjectKeyIdentifier */
static int hf_sgp22_ciName;                       /* UTF8String */
static int hf_sgp22_setDefaultDpAddressResult;    /* T_setDefaultDpAddressResult */
static int hf_sgp22_smdpSigned2;                  /* SmdpSigned2 */
static int hf_sgp22_smdpSignature2;               /* OCTET_STRING */
static int hf_sgp22_hashCc;                       /* Octet32 */
static int hf_sgp22_smdpCertificate;              /* Certificate */
static int hf_sgp22_ccRequiredFlag;               /* BOOLEAN */
static int hf_sgp22_bppEuiccOtpk;                 /* OCTET_STRING */
static int hf_sgp22_rpmPending;                   /* NULL */
static int hf_sgp22_downloadResponseOk;           /* PrepareDownloadResponseOk */
static int hf_sgp22_downloadResponseError;        /* PrepareDownloadResponseError */
static int hf_sgp22_euiccSigned2;                 /* EUICCSigned2 */
static int hf_sgp22_euiccSignature2;              /* OCTET_STRING */
static int hf_sgp22_euiccOtpk;                    /* OCTET_STRING */
static int hf_sgp22_additionalInformation;        /* VendorSpecificExtension */
static int hf_sgp22_downloadErrorCode;            /* DownloadErrorCode */
static int hf_sgp22_euiccChallenge;               /* Octet16 */
static int hf_sgp22_notificationMetadataList;     /* SEQUENCE_OF_NotificationMetadata */
static int hf_sgp22_notificationMetadataList_item;  /* NotificationMetadata */
static int hf_sgp22_listNotificationsResultError;  /* T_listNotificationsResultError */
static int hf_sgp22_seqNumber;                    /* INTEGER */
static int hf_sgp22_searchCriteria;               /* T_searchCriteria */
static int hf_sgp22_notificationList;             /* SEQUENCE_OF_PendingNotification */
static int hf_sgp22_notificationList_item;        /* PendingNotification */
static int hf_sgp22_notificationsListResultError;  /* T_notificationsListResultError */
static int hf_sgp22_profileInstallationResult;    /* ProfileInstallationResult */
static int hf_sgp22_otherSignedNotification;      /* OtherSignedNotification */
static int hf_sgp22_tbsOtherNotification;         /* NotificationMetadata */
static int hf_sgp22_euiccCertificate;             /* Certificate */
static int hf_sgp22_nextCertInChain;              /* Certificate */
static int hf_sgp22_otherCertsInChain;            /* CertificateChain */
static int hf_sgp22_deleteNotificationStatus;     /* T_deleteNotificationStatus */
static int hf_sgp22_serverSigned1;                /* ServerSigned1 */
static int hf_sgp22_serverSignature1;             /* OCTET_STRING */
static int hf_sgp22_euiccCiPKIdToBeUsed;          /* SubjectKeyIdentifier */
static int hf_sgp22_serverCertificate;            /* Certificate */
static int hf_sgp22_ctxParams1;                   /* CtxParams1 */
static int hf_sgp22_crlList;                      /* SEQUENCE_OF_CertificateList */
static int hf_sgp22_crlList_item;                 /* CertificateList */
static int hf_sgp22_serverAddress;                /* UTF8String */
static int hf_sgp22_serverChallenge;              /* Octet16 */
static int hf_sgp22_sessionContext;               /* SessionContext */
static int hf_sgp22_serverRspCapability;          /* ServerRspCapability */
static int hf_sgp22_ctxParamsForCommonAuthentication;  /* CtxParamsForCommonAuthentication */
static int hf_sgp22_ctxParamsForDeviceChange;     /* CtxParamsForDeviceChange */
static int hf_sgp22_ctxParamsForProfileRecovery;  /* CtxParamsForProfileRecovery */
static int hf_sgp22_ctxParamsForPushServiceRegistration;  /* CtxParamsForPushServiceRegistration */
static int hf_sgp22_matchingId;                   /* UTF8String */
static int hf_sgp22_deviceInfo;                   /* DeviceInfo */
static int hf_sgp22_operationType;                /* OperationType */
static int hf_sgp22_matchingIdSource;             /* MatchingIdSource */
static int hf_sgp22_vendorSpecificExtension;      /* VendorSpecificExtension */
static int hf_sgp22_targetEidValue;               /* Octet16 */
static int hf_sgp22_targetTacValue;               /* Octet4 */
static int hf_sgp22_selectedPushService;          /* OBJECT_IDENTIFIER */
static int hf_sgp22_pushToken;                    /* UTF8String */
static int hf_sgp22_none;                         /* NULL */
static int hf_sgp22_activationCode;               /* NULL */
static int hf_sgp22_smdsOid;                      /* OBJECT_IDENTIFIER */
static int hf_sgp22_serverSvn;                    /* VersionType */
static int hf_sgp22_crlStaplingV3Used;            /* BOOLEAN */
static int hf_sgp22_euiccCiPKIdToBeUsedV3;        /* SubjectKeyIdentifier */
static int hf_sgp22_supportedPushServices;        /* T_supportedPushServices */
static int hf_sgp22_supportedPushServices_item;   /* OBJECT_IDENTIFIER */
static int hf_sgp22_authenticateResponseOk;       /* AuthenticateResponseOk */
static int hf_sgp22_authenticateResponseError;    /* AuthenticateResponseError */
static int hf_sgp22_euiccSigned1;                 /* EuiccSigned1 */
static int hf_sgp22_euiccSignature1;              /* OCTET_STRING */
static int hf_sgp22_euiccInfo2;                   /* EUICCInfo2 */
static int hf_sgp22_authenticateErrorCode;        /* AuthenticateErrorCode */
static int hf_sgp22_reason;                       /* CancelSessionReason */
static int hf_sgp22_cancelSessionResponseOk;      /* CancelSessionResponseOk */
static int hf_sgp22_cancelSessionResponseError;   /* T_cancelSessionResponseError */
static int hf_sgp22_euiccCancelSessionSigned;     /* EuiccCancelSessionSigned */
static int hf_sgp22_euiccCancelSessionSignature;  /* OCTET_STRING */
static int hf_sgp22_searchCriteria_01;            /* T_searchCriteria_01 */
static int hf_sgp22_isdpAid;                      /* OctetTo16 */
static int hf_sgp22_searchCriteria_02;            /* T_searchCriteria_02 */
static int hf_sgp22_profileInfoListOk;            /* SEQUENCE_OF_ProfileInfo */
static int hf_sgp22_profileInfoListOk_item;       /* ProfileInfo */
static int hf_sgp22_profileInfoListError;         /* ProfileInfoListError */
static int hf_sgp22_profileState;                 /* ProfileState */
static int hf_sgp22_profileNickname;              /* UTF8String_SIZE_0_64 */
static int hf_sgp22_enabledOnEsimPort;            /* INTEGER */
static int hf_sgp22_profileSize;                  /* INTEGER */
static int hf_sgp22_profileIdentifier;            /* T_profileIdentifier */
static int hf_sgp22_refreshFlag;                  /* BOOLEAN */
static int hf_sgp22_targetEsimPort;               /* INTEGER */
static int hf_sgp22_enableResult_01;              /* T_enableResult */
static int hf_sgp22_profileIdentifier_01;         /* T_profileIdentifier_01 */
static int hf_sgp22_disableResult_01;             /* T_disableResult */
static int hf_sgp22_deleteResult_01;              /* T_deleteResult */
static int hf_sgp22_resetOptions;                 /* T_resetOptions */
static int hf_sgp22_resetResult;                  /* T_resetResult */
static int hf_sgp22_tagList_01;                   /* Octet1 */
static int hf_sgp22_eidValue;                     /* Octet16 */
static int hf_sgp22_setNicknameResult;            /* T_setNicknameResult */
static int hf_sgp22_rat;                          /* RulesAuthorisationTable */
static int hf_sgp22_RulesAuthorisationTable_item;  /* ProfilePolicyAuthorisationRule */
static int hf_sgp22_pprIds;                       /* PprIds */
static int hf_sgp22_allowedOperators;             /* SEQUENCE_OF_OperatorId */
static int hf_sgp22_allowedOperators_item;        /* OperatorId */
static int hf_sgp22_pprFlags;                     /* T_pprFlags */
static int hf_sgp22_metadataUpdateEnabledProfile;  /* MetadataUpdateEnabledProfile */
static int hf_sgp22_pendingOperationAlert;        /* ServerWithPendingOperation */
static int hf_sgp22_pollingAddress_01;            /* NULL */
static int hf_sgp22_rootSmds;                     /* NULL */
static int hf_sgp22_defaultSmdp;                  /* NULL */
static int hf_sgp22_explicitAddress;              /* UTF8String */
static int hf_sgp22_smdsSigned2;                  /* SmdsSigned2 */
static int hf_sgp22_smdsSignature2;               /* OCTET_STRING */
static int hf_sgp22_requestSpecificData;          /* T_requestSpecificData */
static int hf_sgp22_eventList;                    /* T_eventList */
static int hf_sgp22_eventEntries;                 /* SEQUENCE_OF_EventRecordV3 */
static int hf_sgp22_eventEntries_item;            /* EventRecordV3 */
static int hf_sgp22_ecId;                         /* OCTET_STRING_SIZE_16_32 */
static int hf_sgp22_pushServiceRefreshTime;       /* GeneralizedTime */
static int hf_sgp22_pushServiceRegistrationResult;  /* T_pushServiceRegistrationResult */
static int hf_sgp22_eventId;                      /* UTF8String */
static int hf_sgp22_rspServerAddress;             /* UTF8String */
static int hf_sgp22_eventType;                    /* INTEGER */
static int hf_sgp22_hashedIccids;                 /* T_hashedIccids */
static int hf_sgp22_hashedIccids_item;            /* OCTET_STRING_SIZE_32 */
static int hf_sgp22_salt;                         /* OCTET_STRING_SIZE_8_16 */
static int hf_sgp22_operatorId;                   /* OperatorId */
static int hf_sgp22_verifySmdsResponseOk;         /* NULL */
static int hf_sgp22_verifySmdsResponseError;      /* T_verifySmdsResponseError */
static int hf_sgp22_smdpSigned3;                  /* SmdpSigned3 */
static int hf_sgp22_smdpSignature3;               /* OCTET_STRING */
static int hf_sgp22_rpmPackage;                   /* RpmPackage */
static int hf_sgp22_smdpSigned4;                  /* SmdpSigned4 */
static int hf_sgp22_smdpSignature4;               /* OCTET_STRING */
static int hf_sgp22_activationCodeForProfileRecovery;  /* UTF8String_SIZE_0_255 */
static int hf_sgp22_prepareDeviceChangeResponseOk;  /* PrepareDeviceChangeResponseOk */
static int hf_sgp22_prepareDeviceChangeResponseError;  /* PrepareDeviceChangeResponseError */
static int hf_sgp22_euiccSigned3;                 /* EUICCSigned3 */
static int hf_sgp22_euiccSignature3;              /* OCTET_STRING */
static int hf_sgp22_eacEuiccOtpk;                 /* OCTET_STRING */
static int hf_sgp22_smdpSigned5;                  /* SmdpSigned5 */
static int hf_sgp22_smdpSignature5;               /* OCTET_STRING */
static int hf_sgp22_deviceChangeResponse;         /* DeviceChangeResponse */
static int hf_sgp22_deviceChangeData;             /* DeviceChangeData */
static int hf_sgp22_encryptedDeviceChangeData;    /* EncryptedDeviceChangeData */
static int hf_sgp22_deleteNotificationForDcSupport;  /* NULL */
static int hf_sgp22_profileRecoverySupport;       /* NULL */
static int hf_sgp22_profileRecoveryValidityPeriod;  /* GeneralizedTime */
static int hf_sgp22_eacSmdpOtpk;                  /* OCTET_STRING */
static int hf_sgp22_sequenceOf87;                 /* T_sequenceOf87 */
static int hf_sgp22_sequenceOf87_item;            /* OCTET_STRING */
static int hf_sgp22_verifyDeviceChangeOk;         /* DeviceChangeData */
static int hf_sgp22_verifyDeviceChangeError;      /* T_verifyDeviceChangeError */
static int hf_sgp22_smdpSigned6;                  /* SmdpSigned6 */
static int hf_sgp22_smdpSignature6;               /* OCTET_STRING */
static int hf_sgp22_requestSpecificData_01;       /* T_requestSpecificData_01 */
static int hf_sgp22_retryData;                    /* T_retryData */
static int hf_sgp22_retryDelay;                   /* INTEGER */
static int hf_sgp22_dcSessionId;                  /* OCTET_STRING_SIZE_1_16 */
static int hf_sgp22_verifySmdpResponseOk;         /* NULL */
static int hf_sgp22_verifySmdpResponseError;      /* T_verifySmdpResponseError */
static int hf_sgp22_verifyProfileRecoveryOk;      /* NULL */
static int hf_sgp22_verifyProfileRecoveryError;   /* T_verifyProfileRecoveryError */
static int hf_sgp22_startDownload;                /* T_startDownload */
static int hf_sgp22_activationCode_01;            /* UTF8String_SIZE_0_255 */
static int hf_sgp22_confirmDownload;              /* T_confirmDownload */
static int hf_sgp22_enable_01;                    /* NULL */
static int hf_sgp22_confirmationCode;             /* UTF8String */
static int hf_sgp22_pinCode;                      /* UTF8String_SIZE_4_8 */
static int hf_sgp22_listProfiles;                 /* NULL */
static int hf_sgp22_enableProfile;                /* T_enableProfile */
static int hf_sgp22_disableProfile;               /* T_disableProfile */
static int hf_sgp22_deleteProfile;                /* T_deleteProfile */
static int hf_sgp22_euiccMemReset;                /* T_euiccMemReset */
static int hf_sgp22_changeConfirmationPin;        /* UTF8String_SIZE_9_17 */
static int hf_sgp22_setRpmAllow;                  /* BOOLEAN */
static int hf_sgp22_pollRpmPackage;               /* T_pollRpmPackage */
static int hf_sgp22_confirmRpmPackage;            /* T_confirmRpmPackage */
static int hf_sgp22_cancelSession;                /* NULL */
static int hf_sgp22_resultCode;                   /* E4EResultCode */
static int hf_sgp22_resultData;                   /* T_resultData */
static int hf_sgp22_startDownloadResponse;        /* T_startDownloadResponse */
static int hf_sgp22_ccRequired;                   /* NULL */
static int hf_sgp22_listProfilesResponse;         /* T_listProfilesResponse */
static int hf_sgp22_listProfilesResponse_item;    /* T_listProfilesResponse_item */
static int hf_sgp22_pollRpmPackageResponse;       /* T_pollRpmPackageResponse */
static int hf_sgp22_confirmDownloadResponse;      /* T_confirmDownloadResponse */
static int hf_sgp22_initiateAuthenticationRequest;  /* InitiateAuthenticationRequest */
static int hf_sgp22_authenticateClientRequest;    /* AuthenticateClientRequest */
static int hf_sgp22_getBoundProfilePackageRequest;  /* GetBoundProfilePackageRequest */
static int hf_sgp22_cancelSessionRequestEs9;      /* CancelSessionRequestEs9 */
static int hf_sgp22_handleNotification;           /* HandleNotification */
static int hf_sgp22_confirmDeviceChangeRequest;   /* ConfirmDeviceChangeRequest */
static int hf_sgp22_checkEventRequest;            /* CheckEventRequest */
static int hf_sgp22_checkProgressRequest;         /* CheckProgressRequest */
static int hf_sgp22_initiateAuthenticationResponse;  /* InitiateAuthenticationResponse */
static int hf_sgp22_authenticateClientResponseEs9;  /* AuthenticateClientResponseEs9 */
static int hf_sgp22_getBoundProfilePackageResponse;  /* GetBoundProfilePackageResponse */
static int hf_sgp22_cancelSessionResponseEs9;     /* CancelSessionResponseEs9 */
static int hf_sgp22_authenticateClientResponseEs11;  /* AuthenticateClientResponseEs11 */
static int hf_sgp22_confirmDeviceChangeResponse;  /* ConfirmDeviceChangeResponse */
static int hf_sgp22_checkEventResponse;           /* CheckEventResponse */
static int hf_sgp22_checkProgressResponse;        /* CheckProgressResponse */
static int hf_sgp22_smdpAddress;                  /* UTF8String */
static int hf_sgp22_euiccInfo1;                   /* EUICCInfo1 */
static int hf_sgp22_initiateAuthenticationOk;     /* InitiateAuthenticationOkEs9 */
static int hf_sgp22_initiateAuthenticationError;  /* T_initiateAuthenticationError */
static int hf_sgp22_authenticateServerResponse;   /* AuthenticateServerResponse */
static int hf_sgp22_deleteNotificationForDc;      /* DeleteNotificationForDc */
static int hf_sgp22_authenticateClientOk;         /* AuthenticateClientOk */
static int hf_sgp22_authenticateClientError;      /* T_authenticateClientError */
static int hf_sgp22_authenticateClientOkRpm;      /* AuthenticateClientOkRpm */
static int hf_sgp22_authenticateClientOkDeviceChange;  /* AuthenticateClientOkDeviceChange */
static int hf_sgp22_authenticateClientOkDelayedDeviceChange;  /* AuthenticateClientOkDelayedDeviceChange */
static int hf_sgp22_profileMetadata;              /* StoreMetadataRequest */
static int hf_sgp22_serviceProviderMessageForDc;  /* LocalisedTextMessage */
static int hf_sgp22_prepareDownloadResponse;      /* PrepareDownloadResponse */
static int hf_sgp22_getBoundProfilePackageOk;     /* GetBoundProfilePackageOk */
static int hf_sgp22_getBoundProfilePackageError;  /* T_getBoundProfilePackageError */
static int hf_sgp22_boundProfilePackage;          /* BoundProfilePackage */
static int hf_sgp22_pendingNotification;          /* PendingNotification */
static int hf_sgp22_cancelSessionResponse;        /* CancelSessionResponse */
static int hf_sgp22_cancelSessionOk;              /* CancelSessionOk */
static int hf_sgp22_cancelSessionError;           /* T_cancelSessionError */
static int hf_sgp22_authenticateClientOk_01;      /* AuthenticateClientOkEs11V2 */
static int hf_sgp22_authenticateClientError_01;   /* T_authenticateClientError_01 */
static int hf_sgp22_authenticateClientOkV3;       /* AuthenticateClientOkEs11V3 */
static int hf_sgp22_eventEntries_01;              /* SEQUENCE_OF_EventRecord */
static int hf_sgp22_eventEntries_item_01;         /* EventRecord */
static int hf_sgp22_smdsAddress;                  /* UTF8String */
static int hf_sgp22_checkEventOk;                 /* CheckEventOk */
static int hf_sgp22_checkEventError;              /* T_checkEventError */
static int hf_sgp22_isPendingEvent;               /* BOOLEAN */
static int hf_sgp22_prepareDeviceChangeResponse;  /* PrepareDeviceChangeResponse */
static int hf_sgp22_confirmDeviceChangeOk;        /* ConfirmDeviceChangeOk */
static int hf_sgp22_confirmDeviceChangeError;     /* T_confirmDeviceChangeError */
static int hf_sgp22_checkProgressOk;              /* CheckProgressOk */
static int hf_sgp22_checkProgressError;           /* T_checkProgressError */
/* named bits */
static int hf_sgp22_UICCCapability_contactlessSupport;
static int hf_sgp22_UICCCapability_usimSupport;
static int hf_sgp22_UICCCapability_isimSupport;
static int hf_sgp22_UICCCapability_csimSupport;
static int hf_sgp22_UICCCapability_akaMilenage;
static int hf_sgp22_UICCCapability_akaCave;
static int hf_sgp22_UICCCapability_akaTuak128;
static int hf_sgp22_UICCCapability_akaTuak256;
static int hf_sgp22_UICCCapability_usimTestAlgorithm;
static int hf_sgp22_UICCCapability_rfu2;
static int hf_sgp22_UICCCapability_gbaAuthenUsim;
static int hf_sgp22_UICCCapability_gbaAuthenISim;
static int hf_sgp22_UICCCapability_mbmsAuthenUsim;
static int hf_sgp22_UICCCapability_eapClient;
static int hf_sgp22_UICCCapability_javacard;
static int hf_sgp22_UICCCapability_multos;
static int hf_sgp22_UICCCapability_multipleUsimSupport;
static int hf_sgp22_UICCCapability_multipleIsimSupport;
static int hf_sgp22_UICCCapability_multipleCsimSupport;
static int hf_sgp22_UICCCapability_berTlvFileSupport;
static int hf_sgp22_UICCCapability_dfLinkSupport;
static int hf_sgp22_UICCCapability_catTp;
static int hf_sgp22_UICCCapability_getIdentity;
static int hf_sgp22_UICCCapability_profile_a_x25519;
static int hf_sgp22_UICCCapability_profile_b_p256;
static int hf_sgp22_UICCCapability_suciCalculatorApi;
static int hf_sgp22_UICCCapability_dns_resolution;
static int hf_sgp22_UICCCapability_scp11ac;
static int hf_sgp22_UICCCapability_scp11c_authorization_mechanism;
static int hf_sgp22_UICCCapability_s16mode;
static int hf_sgp22_UICCCapability_eaka;
static int hf_sgp22_UICCCapability_iotminimal;
static int hf_sgp22_PprIds_pprUpdateControl;
static int hf_sgp22_PprIds_ppr1;
static int hf_sgp22_PprIds_ppr2;
static int hf_sgp22_RpmType_enable;
static int hf_sgp22_RpmType_disable;
static int hf_sgp22_RpmType_delete;
static int hf_sgp22_RpmType_listProfileInfo;
static int hf_sgp22_RpmType_contactPcmp;
static int hf_sgp22_T_enterpriseRuleBits_referenceEnterpriseRule;
static int hf_sgp22_T_enterpriseRuleBits_priorityEnterpriseProfile;
static int hf_sgp22_T_enterpriseRuleBits_onlyEnterpriseProfilesCanBeInstalled;
static int hf_sgp22_CatSupportedClasses_a;
static int hf_sgp22_CatSupportedClasses_b;
static int hf_sgp22_CatSupportedClasses_c;
static int hf_sgp22_CatSupportedClasses_d;
static int hf_sgp22_CatSupportedClasses_e;
static int hf_sgp22_CatSupportedClasses_f;
static int hf_sgp22_CatSupportedClasses_g;
static int hf_sgp22_CatSupportedClasses_h;
static int hf_sgp22_CatSupportedClasses_i;
static int hf_sgp22_CatSupportedClasses_j;
static int hf_sgp22_CatSupportedClasses_k;
static int hf_sgp22_CatSupportedClasses_l;
static int hf_sgp22_CatSupportedClasses_m;
static int hf_sgp22_CatSupportedClasses_n;
static int hf_sgp22_CatSupportedClasses_o;
static int hf_sgp22_CatSupportedClasses_p;
static int hf_sgp22_CatSupportedClasses_q;
static int hf_sgp22_CatSupportedClasses_r;
static int hf_sgp22_CatSupportedClasses_s;
static int hf_sgp22_CatSupportedClasses_t;
static int hf_sgp22_CatSupportedClasses_u;
static int hf_sgp22_CatSupportedClasses_v;
static int hf_sgp22_CatSupportedClasses_w;
static int hf_sgp22_CatSupportedClasses_x;
static int hf_sgp22_CatSupportedClasses_y;
static int hf_sgp22_CatSupportedClasses_z;
static int hf_sgp22_CatSupportedClasses_aa;
static int hf_sgp22_CatSupportedClasses_ab;
static int hf_sgp22_CatSupportedClasses_ac;
static int hf_sgp22_CatSupportedClasses_ad;
static int hf_sgp22_CatSupportedClasses_ae;
static int hf_sgp22_CatSupportedClasses_af;
static int hf_sgp22_CatSupportedClasses_ag;
static int hf_sgp22_CatSupportedClasses_ah;
static int hf_sgp22_CatSupportedClasses_ai;
static int hf_sgp22_CatSupportedClasses_aj;
static int hf_sgp22_CatSupportedClasses_ak;
static int hf_sgp22_CatSupportedClasses_al;
static int hf_sgp22_CatSupportedClasses_am;
static int hf_sgp22_LpaRspCapability_crlStaplingV3Support;
static int hf_sgp22_LpaRspCapability_certChainV3Support;
static int hf_sgp22_LpaRspCapability_apduApiSupport;
static int hf_sgp22_LpaRspCapability_enterpriseCapableDevice;
static int hf_sgp22_LpaRspCapability_lpaProxySupport;
static int hf_sgp22_LpaRspCapability_signedSmdsResponseV3Support;
static int hf_sgp22_LpaRspCapability_euiccCiUpdateSupport;
static int hf_sgp22_LpaRspCapability_eventCheckingSupport;
static int hf_sgp22_LpaRspCapability_pushServiceSupport;
static int hf_sgp22_LpaRspCapability_pendingOperationAlertingSupport;
static int hf_sgp22_T_treProperties_isDiscrete;
static int hf_sgp22_T_treProperties_isIntegrated;
static int hf_sgp22_T_treProperties_usesRemoteMemory;
static int hf_sgp22_EuiccRspCapability_additionalProfile;
static int hf_sgp22_EuiccRspCapability_loadCrlSupport;
static int hf_sgp22_EuiccRspCapability_rpmSupport;
static int hf_sgp22_EuiccRspCapability_testProfileSupport;
static int hf_sgp22_EuiccRspCapability_deviceInfoExtensibilitySupport;
static int hf_sgp22_EuiccRspCapability_serviceSpecificDataSupport;
static int hf_sgp22_EuiccRspCapability_hriServerAddressSupport;
static int hf_sgp22_EuiccRspCapability_serviceProviderMessageSupport;
static int hf_sgp22_EuiccRspCapability_lpaProxySupport;
static int hf_sgp22_EuiccRspCapability_enterpriseProfilesSupport;
static int hf_sgp22_EuiccRspCapability_serviceDescriptionSupport;
static int hf_sgp22_EuiccRspCapability_deviceChangeSupport;
static int hf_sgp22_EuiccRspCapability_encryptedDeviceChangeDataSupport;
static int hf_sgp22_EuiccRspCapability_estimatedProfileSizeIndicationSupport;
static int hf_sgp22_EuiccRspCapability_profileSizeInProfilesInfoSupport;
static int hf_sgp22_EuiccRspCapability_crlStaplingV3Support;
static int hf_sgp22_EuiccRspCapability_certChainV3VerificationSupport;
static int hf_sgp22_EuiccRspCapability_signedSmdsResponseV3Support;
static int hf_sgp22_EuiccRspCapability_euiccRspCapInInfo1;
static int hf_sgp22_EuiccRspCapability_osUpdateSupport;
static int hf_sgp22_EuiccRspCapability_cancelForEmptySpnPnSupport;
static int hf_sgp22_EuiccRspCapability_updateNotifConfigInfoSupport;
static int hf_sgp22_EuiccRspCapability_updateMetadataV3Support;
static int hf_sgp22_EuiccRspCapability_v3ObjectsInCtxParamsCASupport;
static int hf_sgp22_EuiccRspCapability_pushServiceRegistrationSupport;
static int hf_sgp22_NotificationEvent_notificationInstall;
static int hf_sgp22_NotificationEvent_notificationLocalEnable;
static int hf_sgp22_NotificationEvent_notificationLocalDisable;
static int hf_sgp22_NotificationEvent_notificationLocalDelete;
static int hf_sgp22_NotificationEvent_notificationRpmEnable;
static int hf_sgp22_NotificationEvent_notificationRpmDisable;
static int hf_sgp22_NotificationEvent_notificationRpmDelete;
static int hf_sgp22_NotificationEvent_loadRpmPackageResult;
static int hf_sgp22_ServiceDescription_voice;
static int hf_sgp22_ServiceDescription_data;
static int hf_sgp22_T_euiccConfiguration_lpaeUsingCatSupported;
static int hf_sgp22_T_euiccConfiguration_lpaeUsingScwsSupported;
static int hf_sgp22_T_euiccConfiguration_enabledProfile;
static int hf_sgp22_T_euiccConfiguration_lpaeUsingE4Esupported;
static int hf_sgp22_T_lpaeOption_activateCatBasedLpae;
static int hf_sgp22_T_lpaeOption_activateScwsBasedLpae;
static int hf_sgp22_OperationType_profileDownload;
static int hf_sgp22_OperationType_rpm;
static int hf_sgp22_ServerRspCapability_crlStaplingV3Support;
static int hf_sgp22_ServerRspCapability_eventListSigningV3Support;
static int hf_sgp22_ServerRspCapability_pushServiceV3Support;
static int hf_sgp22_ServerRspCapability_cancelForEmptySpnPnSupport;
static int hf_sgp22_ServerRspCapability_cancelForSessionAbortedSupport;
static int hf_sgp22_T_resetOptions_deleteOperationalProfiles;
static int hf_sgp22_T_resetOptions_deleteFieldLoadedTestProfiles;
static int hf_sgp22_T_resetOptions_resetDefaultSmdpAddress;
static int hf_sgp22_T_resetOptions_deletePreLoadedTestProfiles;
static int hf_sgp22_T_resetOptions_deleteProvisioningProfiles;
static int hf_sgp22_T_pprFlags_consentRequired;

static int ett_sgp22;
static int ett_sgp22_UICCCapability;
static int ett_sgp22_PermittedEins;
static int ett_sgp22_PprIds;
static int ett_sgp22_OperatorId;
static int ett_sgp22_RpmConfiguration;
static int ett_sgp22_T_managingDpList;
static int ett_sgp22_T_managingDpList_item;
static int ett_sgp22_RpmType;
static int ett_sgp22_LocalisedTextMessage;
static int ett_sgp22_LprConfiguration;
static int ett_sgp22_CertificateChain;
static int ett_sgp22_EnterpriseConfiguration;
static int ett_sgp22_T_enterpriseRules;
static int ett_sgp22_T_enterpriseRuleBits;
static int ett_sgp22_VendorSpecificExtension;
static int ett_sgp22_VendorSpecificExtension_item;
static int ett_sgp22_DeviceChangeConfiguration;
static int ett_sgp22_T_requestToDp;
static int ett_sgp22_T_usingStoredAc;
static int ett_sgp22_BoundProfilePackage_U;
static int ett_sgp22_T_firstSequenceOf87;
static int ett_sgp22_T_sequenceOf88;
static int ett_sgp22_T_secondSequenceOf87;
static int ett_sgp22_T_sequenceOf86;
static int ett_sgp22_ProfileInstallationResult_U;
static int ett_sgp22_ProfileInstallationResultData_U;
static int ett_sgp22_T_finalResult;
static int ett_sgp22_SuccessResult;
static int ett_sgp22_ErrorResult;
static int ett_sgp22_RpmPackage;
static int ett_sgp22_RpmCommand;
static int ett_sgp22_T_rpmCommandDetails;
static int ett_sgp22_T_enable;
static int ett_sgp22_T_disable;
static int ett_sgp22_T_delete;
static int ett_sgp22_T_updateMetadata;
static int ett_sgp22_T_contactPcmp;
static int ett_sgp22_LoadRpmPackageResult_U;
static int ett_sgp22_LoadRpmPackageResultSigned;
static int ett_sgp22_LoadRpmPackageResultDataSigned;
static int ett_sgp22_T_finalResult_01;
static int ett_sgp22_SEQUENCE_OF_RpmCommandResult;
static int ett_sgp22_RpmCommandResult;
static int ett_sgp22_T_rpmCommandResultData;
static int ett_sgp22_ContactPcmpResponse;
static int ett_sgp22_T_contactPcmpResponseOk;
static int ett_sgp22_LoadRpmPackageResultNotSigned;
static int ett_sgp22_DeleteNotificationForDc_U;
static int ett_sgp22_DeviceInfo;
static int ett_sgp22_T_preferredLanguages;
static int ett_sgp22_DeviceCapabilities;
static int ett_sgp22_CatSupportedClasses;
static int ett_sgp22_DeviceAdditionalFeatureSupport;
static int ett_sgp22_LpaRspCapability;
static int ett_sgp22_EUICCInfo1_U;
static int ett_sgp22_SEQUENCE_OF_SubjectKeyIdentifier;
static int ett_sgp22_EUICCInfo2_U;
static int ett_sgp22_T_treProperties;
static int ett_sgp22_SEQUENCE_OF_VersionType;
static int ett_sgp22_EuiccRspCapability;
static int ett_sgp22_CertificationDataObject;
static int ett_sgp22_IoTSpecificInfo;
static int ett_sgp22_UpdateMetadataRequest_U;
static int ett_sgp22_SEQUENCE_OF_NotificationConfigurationInformation;
static int ett_sgp22_InitialiseSecureChannelRequest_U;
static int ett_sgp22_ControlRefTemplate;
static int ett_sgp22_ConfigureISDPRequest_U;
static int ett_sgp22_DpProprietaryData;
static int ett_sgp22_StoreMetadataRequest_U;
static int ett_sgp22_NotificationEvent;
static int ett_sgp22_NotificationConfigurationInformation;
static int ett_sgp22_ServiceDescription;
static int ett_sgp22_ReplaceSessionKeysRequest_U;
static int ett_sgp22_ISDRProprietaryApplicationTemplate_U;
static int ett_sgp22_T_euiccConfiguration;
static int ett_sgp22_LpaeActivationRequest_U;
static int ett_sgp22_T_lpaeOption;
static int ett_sgp22_LpaeActivationResponse_U;
static int ett_sgp22_EuiccConfiguredDataRequest_U;
static int ett_sgp22_EuiccConfiguredDataResponse_U;
static int ett_sgp22_T_additionalRootDsAddresses;
static int ett_sgp22_T_ciList;
static int ett_sgp22_T_ciList_item;
static int ett_sgp22_SetDefaultDpAddressRequest_U;
static int ett_sgp22_SetDefaultDpAddressResponse_U;
static int ett_sgp22_PrepareDownloadRequest_U;
static int ett_sgp22_SmdpSigned2;
static int ett_sgp22_PrepareDownloadResponse_U;
static int ett_sgp22_PrepareDownloadResponseOk;
static int ett_sgp22_EUICCSigned2;
static int ett_sgp22_PrepareDownloadResponseError;
static int ett_sgp22_GetEuiccChallengeRequest_U;
static int ett_sgp22_GetEuiccChallengeResponse_U;
static int ett_sgp22_GetEuiccInfo1Request_U;
static int ett_sgp22_GetEuiccInfo2Request_U;
static int ett_sgp22_ListNotificationRequest_U;
static int ett_sgp22_ListNotificationResponse_U;
static int ett_sgp22_SEQUENCE_OF_NotificationMetadata;
static int ett_sgp22_NotificationMetadata_U;
static int ett_sgp22_RetrieveNotificationsListRequest_U;
static int ett_sgp22_T_searchCriteria;
static int ett_sgp22_RetrieveNotificationsListResponse_U;
static int ett_sgp22_SEQUENCE_OF_PendingNotification;
static int ett_sgp22_PendingNotification;
static int ett_sgp22_OtherSignedNotification;
static int ett_sgp22_NotificationSentRequest_U;
static int ett_sgp22_NotificationSentResponse_U;
static int ett_sgp22_AuthenticateServerRequest_U;
static int ett_sgp22_SEQUENCE_OF_CertificateList;
static int ett_sgp22_ServerSigned1;
static int ett_sgp22_CtxParams1;
static int ett_sgp22_CtxParamsForCommonAuthentication;
static int ett_sgp22_CtxParamsForDeviceChange;
static int ett_sgp22_CtxParamsForProfileRecovery;
static int ett_sgp22_CtxParamsForPushServiceRegistration;
static int ett_sgp22_MatchingIdSource;
static int ett_sgp22_OperationType;
static int ett_sgp22_SessionContext;
static int ett_sgp22_T_supportedPushServices;
static int ett_sgp22_ServerRspCapability;
static int ett_sgp22_AuthenticateServerResponse_U;
static int ett_sgp22_AuthenticateResponseOk;
static int ett_sgp22_EuiccSigned1;
static int ett_sgp22_AuthenticateResponseError;
static int ett_sgp22_CancelSessionRequest_U;
static int ett_sgp22_CancelSessionResponse_U;
static int ett_sgp22_CancelSessionResponseOk;
static int ett_sgp22_EuiccCancelSessionSigned;
static int ett_sgp22_ProfileInfoListRequest_U;
static int ett_sgp22_T_searchCriteria_01;
static int ett_sgp22_ListProfileInfo_U;
static int ett_sgp22_T_searchCriteria_02;
static int ett_sgp22_ProfileInfoListResponse_U;
static int ett_sgp22_SEQUENCE_OF_ProfileInfo;
static int ett_sgp22_ProfileInfo_U;
static int ett_sgp22_EnableProfileRequest_U;
static int ett_sgp22_T_profileIdentifier;
static int ett_sgp22_EnableProfileResponse_U;
static int ett_sgp22_DisableProfileRequest_U;
static int ett_sgp22_T_profileIdentifier_01;
static int ett_sgp22_DisableProfileResponse_U;
static int ett_sgp22_DeleteProfileRequest_U;
static int ett_sgp22_DeleteProfileResponse_U;
static int ett_sgp22_EuiccMemoryResetRequest_U;
static int ett_sgp22_T_resetOptions;
static int ett_sgp22_EuiccMemoryResetResponse_U;
static int ett_sgp22_GetEuiccDataRequest_U;
static int ett_sgp22_GetEuiccDataResponse_U;
static int ett_sgp22_SetNicknameRequest_U;
static int ett_sgp22_SetNicknameResponse_U;
static int ett_sgp22_GetRatRequest_U;
static int ett_sgp22_GetRatResponse_U;
static int ett_sgp22_RulesAuthorisationTable;
static int ett_sgp22_ProfilePolicyAuthorisationRule;
static int ett_sgp22_SEQUENCE_OF_OperatorId;
static int ett_sgp22_T_pprFlags;
static int ett_sgp22_AlertData_U;
static int ett_sgp22_MetadataUpdateEnabledProfile;
static int ett_sgp22_ServerWithPendingOperation;
static int ett_sgp22_VerifySmdsResponseRequest_U;
static int ett_sgp22_SmdsSigned2;
static int ett_sgp22_T_requestSpecificData;
static int ett_sgp22_T_eventList;
static int ett_sgp22_SEQUENCE_OF_EventRecordV3;
static int ett_sgp22_T_pushServiceRegistrationResult;
static int ett_sgp22_EventRecordV3;
static int ett_sgp22_T_hashedIccids;
static int ett_sgp22_VerifySmdsResponseResponse_U;
static int ett_sgp22_LoadRpmPackageRequest_U;
static int ett_sgp22_SmdpSigned3;
static int ett_sgp22_PrepareDeviceChangeRequest_U;
static int ett_sgp22_SmdpSigned4;
static int ett_sgp22_PrepareDeviceChangeResponse_U;
static int ett_sgp22_PrepareDeviceChangeResponseOk;
static int ett_sgp22_EUICCSigned3;
static int ett_sgp22_PrepareDeviceChangeResponseError;
static int ett_sgp22_VerifyDeviceChangeRequest_U;
static int ett_sgp22_SmdpSigned5;
static int ett_sgp22_DeviceChangeResponse;
static int ett_sgp22_DeviceChangeData;
static int ett_sgp22_EncryptedDeviceChangeData;
static int ett_sgp22_T_sequenceOf87;
static int ett_sgp22_VerifyDeviceChangeResponse_U;
static int ett_sgp22_VerifySmdpResponseRequest_U;
static int ett_sgp22_SmdpSigned6;
static int ett_sgp22_T_requestSpecificData_01;
static int ett_sgp22_T_retryData;
static int ett_sgp22_VerifySmdpResponseResponse_U;
static int ett_sgp22_VerifyProfileRecoveryRequest_U;
static int ett_sgp22_VerifyProfileRecoveryResponse_U;
static int ett_sgp22_E4ERequest_U;
static int ett_sgp22_T_startDownload;
static int ett_sgp22_T_confirmDownload;
static int ett_sgp22_T_enableProfile;
static int ett_sgp22_T_disableProfile;
static int ett_sgp22_T_deleteProfile;
static int ett_sgp22_T_euiccMemReset;
static int ett_sgp22_T_pollRpmPackage;
static int ett_sgp22_T_confirmRpmPackage;
static int ett_sgp22_E4EResponse_U;
static int ett_sgp22_T_resultData;
static int ett_sgp22_T_startDownloadResponse;
static int ett_sgp22_T_listProfilesResponse;
static int ett_sgp22_T_listProfilesResponse_item;
static int ett_sgp22_T_pollRpmPackageResponse;
static int ett_sgp22_T_confirmDownloadResponse;
static int ett_sgp22_RemoteProfileProvisioningRequest_U;
static int ett_sgp22_RemoteProfileProvisioningResponse_U;
static int ett_sgp22_InitiateAuthenticationRequest_U;
static int ett_sgp22_InitiateAuthenticationResponse_U;
static int ett_sgp22_InitiateAuthenticationOkEs9;
static int ett_sgp22_AuthenticateClientRequest_U;
static int ett_sgp22_AuthenticateClientResponseEs9_U;
static int ett_sgp22_AuthenticateClientOk;
static int ett_sgp22_AuthenticateClientOkRpm;
static int ett_sgp22_AuthenticateClientOkDeviceChange;
static int ett_sgp22_AuthenticateClientOkDelayedDeviceChange;
static int ett_sgp22_GetBoundProfilePackageRequest_U;
static int ett_sgp22_GetBoundProfilePackageResponse_U;
static int ett_sgp22_GetBoundProfilePackageOk;
static int ett_sgp22_HandleNotification_U;
static int ett_sgp22_CancelSessionRequestEs9_U;
static int ett_sgp22_CancelSessionResponseEs9_U;
static int ett_sgp22_CancelSessionOk;
static int ett_sgp22_AuthenticateClientResponseEs11_U;
static int ett_sgp22_AuthenticateClientOkEs11V2;
static int ett_sgp22_SEQUENCE_OF_EventRecord;
static int ett_sgp22_EventRecord;
static int ett_sgp22_AuthenticateClientOkEs11V3;
static int ett_sgp22_CheckEventRequest_U;
static int ett_sgp22_CheckEventResponse_U;
static int ett_sgp22_CheckEventOk;
static int ett_sgp22_ConfirmDeviceChangeRequest_U;
static int ett_sgp22_ConfirmDeviceChangeResponse_U;
static int ett_sgp22_ConfirmDeviceChangeOk;
static int ett_sgp22_CheckProgressRequest_U;
static int ett_sgp22_CheckProgressResponse_U;
static int ett_sgp22_CheckProgressOk;


static int * const UICCCapability_bits[] = {
  &hf_sgp22_UICCCapability_contactlessSupport,
  &hf_sgp22_UICCCapability_usimSupport,
  &hf_sgp22_UICCCapability_isimSupport,
  &hf_sgp22_UICCCapability_csimSupport,
  &hf_sgp22_UICCCapability_akaMilenage,
  &hf_sgp22_UICCCapability_akaCave,
  &hf_sgp22_UICCCapability_akaTuak128,
  &hf_sgp22_UICCCapability_akaTuak256,
  &hf_sgp22_UICCCapability_usimTestAlgorithm,
  &hf_sgp22_UICCCapability_rfu2,
  &hf_sgp22_UICCCapability_gbaAuthenUsim,
  &hf_sgp22_UICCCapability_gbaAuthenISim,
  &hf_sgp22_UICCCapability_mbmsAuthenUsim,
  &hf_sgp22_UICCCapability_eapClient,
  &hf_sgp22_UICCCapability_javacard,
  &hf_sgp22_UICCCapability_multos,
  &hf_sgp22_UICCCapability_multipleUsimSupport,
  &hf_sgp22_UICCCapability_multipleIsimSupport,
  &hf_sgp22_UICCCapability_multipleCsimSupport,
  &hf_sgp22_UICCCapability_berTlvFileSupport,
  &hf_sgp22_UICCCapability_dfLinkSupport,
  &hf_sgp22_UICCCapability_catTp,
  &hf_sgp22_UICCCapability_getIdentity,
  &hf_sgp22_UICCCapability_profile_a_x25519,
  &hf_sgp22_UICCCapability_profile_b_p256,
  &hf_sgp22_UICCCapability_suciCalculatorApi,
  &hf_sgp22_UICCCapability_dns_resolution,
  &hf_sgp22_UICCCapability_scp11ac,
  &hf_sgp22_UICCCapability_scp11c_authorization_mechanism,
  &hf_sgp22_UICCCapability_s16mode,
  &hf_sgp22_UICCCapability_eaka,
  &hf_sgp22_UICCCapability_iotminimal,
  NULL
};

int
dissect_sgp22_UICCCapability(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    UICCCapability_bits, 32, hf_index, ett_sgp22_UICCCapability,
                                    NULL);

  return offset;
}



int
dissect_sgp22_Octet1(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   1, 1, hf_index, NULL);

  return offset;
}



static int
dissect_sgp22_Octet4(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   4, 4, hf_index, NULL);

  return offset;
}



static int
dissect_sgp22_Octet8(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   8, 8, hf_index, NULL);

  return offset;
}



int
dissect_sgp22_Octet16(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   16, 16, hf_index, NULL);

  return offset;
}



int
dissect_sgp22_OctetTo16(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   1, 16, hf_index, NULL);

  return offset;
}



int
dissect_sgp22_Octet32(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   32, 32, hf_index, NULL);

  return offset;
}



int
dissect_sgp22_VersionType(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  tvbuff_t *next_tvb = NULL;

  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   3, 3, -1, &next_tvb);

  if (next_tvb) {
    wmem_strbuf_t *version_str = wmem_strbuf_create(NULL);
    for (unsigned i = 0; i < 3; i++) {
      uint8_t value = tvb_get_uint8(next_tvb, i);
      if (i < (3 - 1) || value > 0) {
        /* Do not show last value if this is 0, according to spec */
        wmem_strbuf_append_printf(version_str, "%c%u", (i == 0 ? 'v' : '.'), value);
      }
    }
    actx->created_item = proto_tree_add_string(tree, hf_index, next_tvb, 0, -1, wmem_strbuf_finalize(version_str));
  }


  return offset;
}



static int
dissect_sgp22_Iccid_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  tvbuff_t *next_tvb = NULL;

  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   10, 10, -1, &next_tvb);

  if (next_tvb) {
    actx->created_item = proto_tree_add_item(tree, hf_index, next_tvb, 0, -1, ENC_BCD_DIGITS_0_9|ENC_LITTLE_ENDIAN);
  }


  return offset;
}



int
dissect_sgp22_Iccid(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_APP, 26, true, dissect_sgp22_Iccid_U);

  return offset;
}


static const value_string sgp22_RemoteOpId_U_vals[] = {
  {   1, "installBoundProfilePackage" },
  { 0, NULL }
};


static int
dissect_sgp22_RemoteOpId_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}



static int
dissect_sgp22_RemoteOpId(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 2, true, dissect_sgp22_RemoteOpId_U);

  return offset;
}



int
dissect_sgp22_TransactionId(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   1, 16, hf_index, NULL);

  return offset;
}



static int
dissect_sgp22_PrintableString(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_PrintableString,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const ber_sequence_t PermittedEins_sequence_of[1] = {
  { &hf_sgp22_PermittedEins_item, BER_CLASS_UNI, BER_UNI_TAG_PrintableString, BER_FLAGS_NOOWNTAG, dissect_sgp22_PrintableString },
};

static int
dissect_sgp22_PermittedEins(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      PermittedEins_sequence_of, hf_index, ett_sgp22_PermittedEins);

  return offset;
}


static int * const PprIds_bits[] = {
  &hf_sgp22_PprIds_pprUpdateControl,
  &hf_sgp22_PprIds_ppr1,
  &hf_sgp22_PprIds_ppr2,
  NULL
};

int
dissect_sgp22_PprIds(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    PprIds_bits, 3, hf_index, ett_sgp22_PprIds,
                                    NULL);

  return offset;
}



static int
dissect_sgp22_OCTET_STRING_SIZE_3(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   3, 3, hf_index, NULL);

  return offset;
}



static int
dissect_sgp22_OCTET_STRING(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_octet_string(implicit_tag, actx, tree, tvb, offset, hf_index,
                                       NULL);

  return offset;
}


static const ber_sequence_t OperatorId_sequence[] = {
  { &hf_sgp22_mccMnc        , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_3 },
  { &hf_sgp22_gid1          , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_gid2          , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_OperatorId(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   OperatorId_sequence, hf_index, ett_sgp22_OperatorId);

  return offset;
}



static int
dissect_sgp22_OBJECT_IDENTIFIER(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_object_identifier(implicit_tag, actx, tree, tvb, offset, hf_index, NULL);

  return offset;
}


static int * const RpmType_bits[] = {
  &hf_sgp22_RpmType_enable,
  &hf_sgp22_RpmType_disable,
  &hf_sgp22_RpmType_delete,
  &hf_sgp22_RpmType_listProfileInfo,
  &hf_sgp22_RpmType_contactPcmp,
  NULL
};

static int
dissect_sgp22_RpmType(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    RpmType_bits, 5, hf_index, ett_sgp22_RpmType,
                                    NULL);

  return offset;
}


static const ber_sequence_t T_managingDpList_item_sequence[] = {
  { &hf_sgp22_managingDpOid , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { &hf_sgp22_rpmType       , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_RpmType },
  { &hf_sgp22_tagList       , BER_CLASS_APP, 28, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_managingDpList_item(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_managingDpList_item_sequence, hf_index, ett_sgp22_T_managingDpList_item);

  return offset;
}


static const ber_sequence_t T_managingDpList_sequence_of[1] = {
  { &hf_sgp22_managingDpList_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_T_managingDpList_item },
};

static int
dissect_sgp22_T_managingDpList(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_managingDpList_sequence_of, hf_index, ett_sgp22_T_managingDpList);

  return offset;
}



static int
dissect_sgp22_UTF8String(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_UTF8String,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const ber_sequence_t RpmConfiguration_sequence[] = {
  { &hf_sgp22_managingDpList, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_managingDpList },
  { &hf_sgp22_pollingAddress, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_allowedCiPKId , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_pkix1implicit_SubjectKeyIdentifier },
  { &hf_sgp22_profileOwnerOid, BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_RpmConfiguration(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   RpmConfiguration_sequence, hf_index, ett_sgp22_RpmConfiguration);

  return offset;
}


static const ber_sequence_t LocalisedTextMessage_sequence[] = {
  { &hf_sgp22_languageTag   , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_message       , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_LocalisedTextMessage(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   LocalisedTextMessage_sequence, hf_index, ett_sgp22_LocalisedTextMessage);

  return offset;
}



static int
dissect_sgp22_NULL(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_null(implicit_tag, actx, tree, tvb, offset, hf_index);

  return offset;
}


static const ber_sequence_t LprConfiguration_sequence[] = {
  { &hf_sgp22_pcmpAddress   , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_dpiEnable     , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_triggerLprOnEnableProfile, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_LprConfiguration(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   LprConfiguration_sequence, hf_index, ett_sgp22_LprConfiguration);

  return offset;
}


static const ber_sequence_t CertificateChain_sequence_of[1] = {
  { &hf_sgp22_CertificateChain_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_Certificate },
};

static int
dissect_sgp22_CertificateChain(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      CertificateChain_sequence_of, hf_index, ett_sgp22_CertificateChain);

  return offset;
}



static int
dissect_sgp22_UTF8String_SIZE_0_64(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_UTF8String,
                                                        actx, tree, tvb, offset,
                                                        0, 64, hf_index, NULL);

  return offset;
}


static int * const T_enterpriseRuleBits_bits[] = {
  &hf_sgp22_T_enterpriseRuleBits_referenceEnterpriseRule,
  &hf_sgp22_T_enterpriseRuleBits_priorityEnterpriseProfile,
  &hf_sgp22_T_enterpriseRuleBits_onlyEnterpriseProfilesCanBeInstalled,
  NULL
};

static int
dissect_sgp22_T_enterpriseRuleBits(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    T_enterpriseRuleBits_bits, 3, hf_index, ett_sgp22_T_enterpriseRuleBits,
                                    NULL);

  return offset;
}



static int
dissect_sgp22_INTEGER(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t T_enterpriseRules_sequence[] = {
  { &hf_sgp22_enterpriseRuleBits, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_enterpriseRuleBits },
  { &hf_sgp22_numberOfNonEnterpriseProfiles, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_enterpriseRules(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_enterpriseRules_sequence, hf_index, ett_sgp22_T_enterpriseRules);

  return offset;
}


static const ber_sequence_t EnterpriseConfiguration_sequence[] = {
  { &hf_sgp22_enterpriseOid , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { &hf_sgp22_enterpriseName, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_64 },
  { &hf_sgp22_enterpriseRules, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_enterpriseRules },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EnterpriseConfiguration(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EnterpriseConfiguration_sequence, hf_index, ett_sgp22_EnterpriseConfiguration);

  return offset;
}



static int
dissect_sgp22_T_vendorOid(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_object_identifier_str(implicit_tag, actx, tree, tvb, offset, hf_sgp22_vendorOid, &actx->external.direct_reference);

  return offset;
}



static int
dissect_sgp22_T_vendorSpecificData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
offset=call_ber_oid_callback(actx->external.direct_reference, tvb, offset, actx->pinfo, tree, NULL);


  return offset;
}


static const ber_sequence_t VendorSpecificExtension_item_sequence[] = {
  { &hf_sgp22_vendorOid     , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_vendorOid },
  { &hf_sgp22_vendorSpecificData, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_vendorSpecificData },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_VendorSpecificExtension_item(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   VendorSpecificExtension_item_sequence, hf_index, ett_sgp22_VendorSpecificExtension_item);

  return offset;
}


static const ber_sequence_t VendorSpecificExtension_sequence_of[1] = {
  { &hf_sgp22_VendorSpecificExtension_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_VendorSpecificExtension_item },
};

int
dissect_sgp22_VendorSpecificExtension(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      VendorSpecificExtension_sequence_of, hf_index, ett_sgp22_VendorSpecificExtension);

  return offset;
}


static const ber_sequence_t T_requestToDp_sequence[] = {
  { &hf_sgp22_smdpAddressForDc, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_allowedCiPKId , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_pkix1implicit_SubjectKeyIdentifier },
  { &hf_sgp22_eidRequired   , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { &hf_sgp22_tacRequired   , BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_requestToDp(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_requestToDp_sequence, hf_index, ett_sgp22_T_requestToDp);

  return offset;
}



static int
dissect_sgp22_UTF8String_SIZE_0_255(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_UTF8String,
                                                        actx, tree, tvb, offset,
                                                        0, 255, hf_index, NULL);

  return offset;
}


static const ber_sequence_t T_usingStoredAc_sequence[] = {
  { &hf_sgp22_activationCodeForDc, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_255 },
  { &hf_sgp22_deleteOldProfile, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_usingStoredAc(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_usingStoredAc_sequence, hf_index, ett_sgp22_T_usingStoredAc);

  return offset;
}


static const value_string sgp22_DeviceChangeConfiguration_vals[] = {
  {   0, "requestToDp" },
  {   1, "usingStoredAc" },
  { 0, NULL }
};

static const ber_choice_t DeviceChangeConfiguration_choice[] = {
  {   0, &hf_sgp22_requestToDp   , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_requestToDp },
  {   1, &hf_sgp22_usingStoredAc , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_usingStoredAc },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DeviceChangeConfiguration(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 DeviceChangeConfiguration_choice, hf_index, ett_sgp22_DeviceChangeConfiguration,
                                 NULL);

  return offset;
}


static const ber_sequence_t ControlRefTemplate_sequence[] = {
  { &hf_sgp22_keyType       , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet1 },
  { &hf_sgp22_keyLen        , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet1 },
  { &hf_sgp22_hostId        , BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_sgp22_OctetTo16 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ControlRefTemplate(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ControlRefTemplate_sequence, hf_index, ett_sgp22_ControlRefTemplate);

  return offset;
}


static const ber_sequence_t InitialiseSecureChannelRequest_U_sequence[] = {
  { &hf_sgp22_remoteOpId    , BER_CLASS_CON, 2, BER_FLAGS_NOOWNTAG, dissect_sgp22_RemoteOpId },
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_controlRefTemplate, BER_CLASS_CON, 6, BER_FLAGS_IMPLTAG, dissect_sgp22_ControlRefTemplate },
  { &hf_sgp22_smdpOtpk      , BER_CLASS_APP, 73, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_smdpSign      , BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_InitialiseSecureChannelRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   InitialiseSecureChannelRequest_U_sequence, hf_index, ett_sgp22_InitialiseSecureChannelRequest_U);

  return offset;
}



static int
dissect_sgp22_InitialiseSecureChannelRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 35, true, dissect_sgp22_InitialiseSecureChannelRequest_U);

  return offset;
}


static const ber_sequence_t T_firstSequenceOf87_sequence_of[1] = {
  { &hf_sgp22_firstSequenceOf87_item, BER_CLASS_CON, 7, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
};

static int
dissect_sgp22_T_firstSequenceOf87(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_firstSequenceOf87_sequence_of, hf_index, ett_sgp22_T_firstSequenceOf87);

  return offset;
}


static const ber_sequence_t T_sequenceOf88_sequence_of[1] = {
  { &hf_sgp22_sequenceOf88_item, BER_CLASS_CON, 8, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
};

static int
dissect_sgp22_T_sequenceOf88(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_sequenceOf88_sequence_of, hf_index, ett_sgp22_T_sequenceOf88);

  return offset;
}


static const ber_sequence_t T_secondSequenceOf87_sequence_of[1] = {
  { &hf_sgp22_secondSequenceOf87_item, BER_CLASS_CON, 7, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
};

static int
dissect_sgp22_T_secondSequenceOf87(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_secondSequenceOf87_sequence_of, hf_index, ett_sgp22_T_secondSequenceOf87);

  return offset;
}


static const ber_sequence_t T_sequenceOf86_sequence_of[1] = {
  { &hf_sgp22_sequenceOf86_item, BER_CLASS_CON, 6, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
};

static int
dissect_sgp22_T_sequenceOf86(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_sequenceOf86_sequence_of, hf_index, ett_sgp22_T_sequenceOf86);

  return offset;
}


static const ber_sequence_t BoundProfilePackage_U_sequence[] = {
  { &hf_sgp22_initialiseSecureChannelRequest, BER_CLASS_CON, 35, BER_FLAGS_IMPLTAG, dissect_sgp22_InitialiseSecureChannelRequest },
  { &hf_sgp22_firstSequenceOf87, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_firstSequenceOf87 },
  { &hf_sgp22_sequenceOf88  , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_sequenceOf88 },
  { &hf_sgp22_secondSequenceOf87, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_secondSequenceOf87 },
  { &hf_sgp22_sequenceOf86  , BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_T_sequenceOf86 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_BoundProfilePackage_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   BoundProfilePackage_U_sequence, hf_index, ett_sgp22_BoundProfilePackage_U);

  return offset;
}



int
dissect_sgp22_BoundProfilePackage(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 54, true, dissect_sgp22_BoundProfilePackage_U);

  return offset;
}


static int * const NotificationEvent_bits[] = {
  &hf_sgp22_NotificationEvent_notificationInstall,
  &hf_sgp22_NotificationEvent_notificationLocalEnable,
  &hf_sgp22_NotificationEvent_notificationLocalDisable,
  &hf_sgp22_NotificationEvent_notificationLocalDelete,
  &hf_sgp22_NotificationEvent_notificationRpmEnable,
  &hf_sgp22_NotificationEvent_notificationRpmDisable,
  &hf_sgp22_NotificationEvent_notificationRpmDelete,
  &hf_sgp22_NotificationEvent_loadRpmPackageResult,
  NULL
};

int
dissect_sgp22_NotificationEvent(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    NotificationEvent_bits, 8, hf_index, ett_sgp22_NotificationEvent,
                                    NULL);

  return offset;
}


static const ber_sequence_t NotificationMetadata_U_sequence[] = {
  { &hf_sgp22_seqNumber     , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { &hf_sgp22_profileManagementOperation, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_NotificationEvent },
  { &hf_sgp22_notificationAddress, BER_CLASS_UNI, BER_UNI_TAG_UTF8String, BER_FLAGS_NOOWNTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_NotificationMetadata_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   NotificationMetadata_U_sequence, hf_index, ett_sgp22_NotificationMetadata_U);

  return offset;
}



int
dissect_sgp22_NotificationMetadata(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 47, true, dissect_sgp22_NotificationMetadata_U);

  return offset;
}



static int
dissect_sgp22_OCTET_STRING_SIZE_5_16(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   5, 16, hf_index, NULL);

  return offset;
}


static const ber_sequence_t SuccessResult_sequence[] = {
  { &hf_sgp22_aid           , BER_CLASS_APP, 15, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_5_16 },
  { &hf_sgp22_ppiResponse   , BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_NOOWNTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SuccessResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SuccessResult_sequence, hf_index, ett_sgp22_SuccessResult);

  return offset;
}


static const value_string sgp22_BppCommandId_vals[] = {
  {   0, "initialiseSecureChannel" },
  {   1, "configureISDP" },
  {   2, "storeMetadata" },
  {   3, "storeMetadata2" },
  {   4, "replaceSessionKeys" },
  {   5, "loadProfileElements" },
  { 0, NULL }
};


static int
dissect_sgp22_BppCommandId(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_ErrorReason_vals[] = {
  {   1, "incorrectInputValues" },
  {   2, "invalidSignature" },
  {   3, "invalidTransactionId" },
  {   4, "unsupportedCrtValues" },
  {   5, "unsupportedRemoteOperationType" },
  {   6, "unsupportedProfileClass" },
  {   7, "bspStructureError" },
  {   8, "bspSecurityError" },
  {   9, "installFailedDueToIccidAlreadyExistsOnEuicc" },
  {  10, "installFailedDueToInsufficientMemoryForProfile" },
  {  11, "installFailedDueToInterruption" },
  {  12, "installFailedDueToPEProcessingError" },
  {  13, "installFailedDueToDataMismatch" },
  {  14, "testProfileInstallFailedDueToInvalidNaaKey" },
  {  15, "pprNotAllowed" },
  {  17, "enterpriseProfilesNotSupported" },
  {  18, "enterpriseRulesNotAllowed" },
  {  19, "enterpriseProfileNotAllowed" },
  {  20, "enterpriseOidMismatch" },
  {  21, "enterpriseRulesError" },
  {  22, "enterpriseProfilesOnly" },
  {  23, "lprNotSupported" },
  {  26, "unknownTlvInMetadata" },
  { 127, "installFailedDueToUnknownError" },
  { 0, NULL }
};


static int
dissect_sgp22_ErrorReason(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t ErrorResult_sequence[] = {
  { &hf_sgp22_bppCommandId  , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_BppCommandId },
  { &hf_sgp22_errorReason   , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_ErrorReason },
  { &hf_sgp22_ppiResponse   , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_ErrorResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ErrorResult_sequence, hf_index, ett_sgp22_ErrorResult);

  return offset;
}


static const value_string sgp22_T_finalResult_vals[] = {
  {   0, "successResult" },
  {   1, "errorResult" },
  { 0, NULL }
};

static const ber_choice_t T_finalResult_choice[] = {
  {   0, &hf_sgp22_successResult , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_SuccessResult },
  {   1, &hf_sgp22_errorResult   , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_ErrorResult },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_finalResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_finalResult_choice, hf_index, ett_sgp22_T_finalResult,
                                 NULL);

  return offset;
}


static const ber_sequence_t ProfileInstallationResultData_U_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_notificationMetadata, BER_CLASS_CON, 47, BER_FLAGS_IMPLTAG, dissect_sgp22_NotificationMetadata },
  { &hf_sgp22_smdpOid       , BER_CLASS_UNI, BER_UNI_TAG_OID, BER_FLAGS_NOOWNTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { &hf_sgp22_finalResult   , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_T_finalResult },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ProfileInstallationResultData_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ProfileInstallationResultData_U_sequence, hf_index, ett_sgp22_ProfileInstallationResultData_U);

  return offset;
}



int
dissect_sgp22_ProfileInstallationResultData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 39, true, dissect_sgp22_ProfileInstallationResultData_U);

  return offset;
}



int
dissect_sgp22_EuiccSign(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_APP, 55, true, dissect_sgp22_OCTET_STRING);

  return offset;
}


static const ber_sequence_t ProfileInstallationResult_U_sequence[] = {
  { &hf_sgp22_profileInstallationResultData, BER_CLASS_CON, 39, BER_FLAGS_IMPLTAG, dissect_sgp22_ProfileInstallationResultData },
  { &hf_sgp22_euiccSignPIR  , BER_CLASS_APP, 55, BER_FLAGS_NOOWNTAG, dissect_sgp22_EuiccSign },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ProfileInstallationResult_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ProfileInstallationResult_U_sequence, hf_index, ett_sgp22_ProfileInstallationResult_U);

  return offset;
}



static int
dissect_sgp22_ProfileInstallationResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 55, true, dissect_sgp22_ProfileInstallationResult_U);

  return offset;
}


static const ber_sequence_t T_enable_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_enable(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_enable_sequence, hf_index, ett_sgp22_T_enable);

  return offset;
}


static const ber_sequence_t T_disable_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_disable(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_disable_sequence, hf_index, ett_sgp22_T_disable);

  return offset;
}


static const ber_sequence_t T_delete_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_delete(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_delete_sequence, hf_index, ett_sgp22_T_delete);

  return offset;
}


static const value_string sgp22_T_searchCriteria_02_vals[] = {
  {   0, "iccid" },
  {   1, "profileOwnerOid" },
  { 0, NULL }
};

static const ber_choice_t T_searchCriteria_02_choice[] = {
  {   0, &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  {   1, &hf_sgp22_profileOwnerOid, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_searchCriteria_02(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_searchCriteria_02_choice, hf_index, ett_sgp22_T_searchCriteria_02,
                                 NULL);

  return offset;
}


static const ber_sequence_t ListProfileInfo_U_sequence[] = {
  { &hf_sgp22_searchCriteria_02, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_searchCriteria_02 },
  { &hf_sgp22_tagList       , BER_CLASS_APP, 28, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ListProfileInfo_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ListProfileInfo_U_sequence, hf_index, ett_sgp22_ListProfileInfo_U);

  return offset;
}



static int
dissect_sgp22_ListProfileInfo(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 5, true, dissect_sgp22_ListProfileInfo_U);

  return offset;
}



static int
dissect_sgp22_UTF8String_SIZE_0_32(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_UTF8String,
                                                        actx, tree, tvb, offset,
                                                        0, 32, hf_index, NULL);

  return offset;
}


const value_string sgp22_IconType_vals[] = {
  {   0, "jpg" },
  {   1, "png" },
  { 0, NULL }
};


int
dissect_sgp22_IconType(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}



static int
dissect_sgp22_OCTET_STRING_SIZE_0_1024(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   0, 1024, hf_index, NULL);

  return offset;
}


static const ber_sequence_t NotificationConfigurationInformation_sequence[] = {
  { &hf_sgp22_profileManagementOperation, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_NotificationEvent },
  { &hf_sgp22_notificationAddress, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_NotificationConfigurationInformation(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   NotificationConfigurationInformation_sequence, hf_index, ett_sgp22_NotificationConfigurationInformation);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_NotificationConfigurationInformation_sequence_of[1] = {
  { &hf_sgp22_notificationConfigurationInfo_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_NotificationConfigurationInformation },
};

static int
dissect_sgp22_SEQUENCE_OF_NotificationConfigurationInformation(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_NotificationConfigurationInformation_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_NotificationConfigurationInformation);

  return offset;
}


static const ber_sequence_t UpdateMetadataRequest_U_sequence[] = {
  { &hf_sgp22_serviceProviderName, BER_CLASS_CON, 17, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_32 },
  { &hf_sgp22_profileName   , BER_CLASS_CON, 18, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_64 },
  { &hf_sgp22_iconType      , BER_CLASS_CON, 19, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_IconType },
  { &hf_sgp22_icon          , BER_CLASS_CON, 20, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_0_1024 },
  { &hf_sgp22_profilePolicyRules, BER_CLASS_CON, 25, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_PprIds },
  { &hf_sgp22_serviceSpecificDataStoredInEuicc, BER_CLASS_CON, 34, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VendorSpecificExtension },
  { &hf_sgp22_notificationConfigurationInfo, BER_CLASS_CON, 22, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_NotificationConfigurationInformation },
  { &hf_sgp22_tagsForDeletion, BER_CLASS_APP, 28, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_rpmConfiguration, BER_CLASS_CON, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_RpmConfiguration },
  { &hf_sgp22_hriServerAddress, BER_CLASS_CON, 27, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_lprConfiguration, BER_CLASS_CON, 28, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_LprConfiguration },
  { &hf_sgp22_enterpriseConfiguration, BER_CLASS_CON, 29, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_EnterpriseConfiguration },
  { &hf_sgp22_deviceChangeConfiguration, BER_CLASS_CON, 32, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_DeviceChangeConfiguration },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_UpdateMetadataRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   UpdateMetadataRequest_U_sequence, hf_index, ett_sgp22_UpdateMetadataRequest_U);

  return offset;
}



static int
dissect_sgp22_UpdateMetadataRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 42, true, dissect_sgp22_UpdateMetadataRequest_U);

  return offset;
}


static const ber_sequence_t T_updateMetadata_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_updateMetadataRequest, BER_CLASS_CON, 42, BER_FLAGS_NOOWNTAG, dissect_sgp22_UpdateMetadataRequest },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_updateMetadata(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_updateMetadata_sequence, hf_index, ett_sgp22_T_updateMetadata);

  return offset;
}


static const ber_sequence_t T_contactPcmp_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_dpiRpm        , BER_CLASS_UNI, BER_UNI_TAG_UTF8String, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_UTF8String },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_contactPcmp(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_contactPcmp_sequence, hf_index, ett_sgp22_T_contactPcmp);

  return offset;
}


static const value_string sgp22_T_rpmCommandDetails_vals[] = {
  {   1, "enable" },
  {   2, "disable" },
  {   3, "delete" },
  {   4, "listProfileInfo" },
  {   5, "updateMetadata" },
  {   6, "contactPcmp" },
  { 0, NULL }
};

static const ber_choice_t T_rpmCommandDetails_choice[] = {
  {   1, &hf_sgp22_enable        , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_enable },
  {   2, &hf_sgp22_disable       , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_T_disable },
  {   3, &hf_sgp22_delete        , BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_T_delete },
  {   4, &hf_sgp22_listProfileInfo, BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_sgp22_ListProfileInfo },
  {   5, &hf_sgp22_updateMetadata, BER_CLASS_CON, 5, BER_FLAGS_IMPLTAG, dissect_sgp22_T_updateMetadata },
  {   6, &hf_sgp22_contactPcmp   , BER_CLASS_CON, 6, BER_FLAGS_IMPLTAG, dissect_sgp22_T_contactPcmp },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_rpmCommandDetails(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_rpmCommandDetails_choice, hf_index, ett_sgp22_T_rpmCommandDetails,
                                 NULL);

  return offset;
}


static const ber_sequence_t RpmCommand_sequence[] = {
  { &hf_sgp22_continueOnFailure, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { &hf_sgp22_rpmCommandDetails, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_T_rpmCommandDetails },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_RpmCommand(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   RpmCommand_sequence, hf_index, ett_sgp22_RpmCommand);

  return offset;
}


static const ber_sequence_t RpmPackage_sequence_of[1] = {
  { &hf_sgp22_RpmPackage_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_RpmCommand },
};

static int
dissect_sgp22_RpmPackage(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      RpmPackage_sequence_of, hf_index, ett_sgp22_RpmPackage);

  return offset;
}


static const value_string sgp22_T_enableResult_vals[] = {
  {   0, "ok" },
  {   1, "iccidOrAidNotFound" },
  {   2, "profileNotInDisabledState" },
  {   3, "disallowedByPolicy" },
  {   4, "wrongProfileReenabling" },
  {   5, "catBusy" },
  {   6, "disallowedByEnterpriseRule" },
  {   7, "commandError" },
  {   9, "disallowedForRpm" },
  {  10, "noEsimPortAvailable" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_enableResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t EnableProfileResponse_U_sequence[] = {
  { &hf_sgp22_enableResult_01, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_enableResult },
  { &hf_sgp22_targetEsimPort, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EnableProfileResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EnableProfileResponse_U_sequence, hf_index, ett_sgp22_EnableProfileResponse_U);

  return offset;
}



static int
dissect_sgp22_EnableProfileResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 49, true, dissect_sgp22_EnableProfileResponse_U);

  return offset;
}


static const value_string sgp22_T_disableResult_vals[] = {
  {   0, "ok" },
  {   1, "iccidOrAidNotFound" },
  {   2, "profileNotInEnabledState" },
  {   3, "disallowedByPolicy" },
  {   5, "catBusy" },
  {   6, "disallowedByEnterpriseRule" },
  {   7, "commandError" },
  {   9, "disallowedForRpm" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_disableResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t DisableProfileResponse_U_sequence[] = {
  { &hf_sgp22_disableResult_01, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_disableResult },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DisableProfileResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DisableProfileResponse_U_sequence, hf_index, ett_sgp22_DisableProfileResponse_U);

  return offset;
}



static int
dissect_sgp22_DisableProfileResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 50, true, dissect_sgp22_DisableProfileResponse_U);

  return offset;
}


static const value_string sgp22_T_deleteResult_vals[] = {
  {   0, "ok" },
  {   1, "iccidOrAidNotFound" },
  {   2, "profileNotInDisabledState" },
  {   3, "disallowedByPolicy" },
  {   4, "disallowedInTestMode" },
  {   7, "commandError" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_deleteResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t DeleteProfileResponse_U_sequence[] = {
  { &hf_sgp22_deleteResult_01, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_deleteResult },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DeleteProfileResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DeleteProfileResponse_U_sequence, hf_index, ett_sgp22_DeleteProfileResponse_U);

  return offset;
}



static int
dissect_sgp22_DeleteProfileResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 51, true, dissect_sgp22_DeleteProfileResponse_U);

  return offset;
}


const value_string sgp22_ProfileState_vals[] = {
  {   0, "disabled" },
  {   1, "enabled" },
  { 0, NULL }
};


int
dissect_sgp22_ProfileState(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


const value_string sgp22_ProfileClass_vals[] = {
  {   0, "test" },
  {   1, "provisioning" },
  {   2, "operational" },
  { 0, NULL }
};


int
dissect_sgp22_ProfileClass(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t DpProprietaryData_sequence[] = {
  { &hf_sgp22_dpOid         , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_DpProprietaryData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DpProprietaryData_sequence, hf_index, ett_sgp22_DpProprietaryData);

  return offset;
}


static int * const ServiceDescription_bits[] = {
  &hf_sgp22_ServiceDescription_voice,
  &hf_sgp22_ServiceDescription_data,
  NULL
};

static int
dissect_sgp22_ServiceDescription(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    ServiceDescription_bits, 2, hf_index, ett_sgp22_ServiceDescription,
                                    NULL);

  return offset;
}


static const ber_sequence_t ProfileInfo_U_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_isdpAid       , BER_CLASS_APP, 15, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OctetTo16 },
  { &hf_sgp22_profileState  , BER_CLASS_CON, 112, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_ProfileState },
  { &hf_sgp22_profileNickname, BER_CLASS_CON, 16, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_64 },
  { &hf_sgp22_serviceProviderName, BER_CLASS_CON, 17, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_32 },
  { &hf_sgp22_profileName   , BER_CLASS_CON, 18, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_64 },
  { &hf_sgp22_iconType      , BER_CLASS_CON, 19, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_IconType },
  { &hf_sgp22_icon          , BER_CLASS_CON, 20, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_0_1024 },
  { &hf_sgp22_profileClass  , BER_CLASS_CON, 21, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_ProfileClass },
  { &hf_sgp22_notificationConfigurationInfo, BER_CLASS_CON, 22, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_NotificationConfigurationInformation },
  { &hf_sgp22_profileOwner  , BER_CLASS_CON, 23, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OperatorId },
  { &hf_sgp22_dpProprietaryData, BER_CLASS_CON, 24, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_DpProprietaryData },
  { &hf_sgp22_profilePolicyRules, BER_CLASS_CON, 25, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_PprIds },
  { &hf_sgp22_serviceSpecificDataStoredInEuicc, BER_CLASS_CON, 34, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VendorSpecificExtension },
  { &hf_sgp22_rpmConfiguration, BER_CLASS_CON, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_RpmConfiguration },
  { &hf_sgp22_hriServerAddress, BER_CLASS_CON, 27, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_lprConfiguration, BER_CLASS_CON, 28, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_LprConfiguration },
  { &hf_sgp22_enterpriseConfiguration, BER_CLASS_CON, 29, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_EnterpriseConfiguration },
  { &hf_sgp22_serviceDescription, BER_CLASS_CON, 31, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_ServiceDescription },
  { &hf_sgp22_deviceChangeConfiguration, BER_CLASS_CON, 32, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_DeviceChangeConfiguration },
  { &hf_sgp22_enabledOnEsimPort, BER_CLASS_CON, 36, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { &hf_sgp22_profileSize   , BER_CLASS_CON, 37, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ProfileInfo_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ProfileInfo_U_sequence, hf_index, ett_sgp22_ProfileInfo_U);

  return offset;
}



static int
dissect_sgp22_ProfileInfo(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_PRI, 3, true, dissect_sgp22_ProfileInfo_U);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_ProfileInfo_sequence_of[1] = {
  { &hf_sgp22_profileInfoListOk_item, BER_CLASS_PRI, 3, BER_FLAGS_NOOWNTAG, dissect_sgp22_ProfileInfo },
};

static int
dissect_sgp22_SEQUENCE_OF_ProfileInfo(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_ProfileInfo_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_ProfileInfo);

  return offset;
}


static const value_string sgp22_ProfileInfoListError_vals[] = {
  {   1, "incorrectInputValues" },
  {  11, "profileChangeOngoing" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_ProfileInfoListError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_ProfileInfoListResponse_U_vals[] = {
  {   0, "profileInfoListOk" },
  {   1, "profileInfoListError" },
  { 0, NULL }
};

static const ber_choice_t ProfileInfoListResponse_U_choice[] = {
  {   0, &hf_sgp22_profileInfoListOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_ProfileInfo },
  {   1, &hf_sgp22_profileInfoListError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_ProfileInfoListError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ProfileInfoListResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 ProfileInfoListResponse_U_choice, hf_index, ett_sgp22_ProfileInfoListResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_ProfileInfoListResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 45, true, dissect_sgp22_ProfileInfoListResponse_U);

  return offset;
}


static const value_string sgp22_UpdateMetadataResponse_U_vals[] = {
  {   0, "ok" },
  {   6, "enterpriseConfigurationNotAllowed" },
  {   7, "commandError" },
  {  12, "pprUpdateInvalidSetting" },
  {  14, "invalidRpmConfiguration" },
  {  15, "deleteNotAllowed" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_UpdateMetadataResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}



static int
dissect_sgp22_UpdateMetadataResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 42, true, dissect_sgp22_UpdateMetadataResponse_U);

  return offset;
}


static const ber_sequence_t T_contactPcmpResponseOk_sequence[] = {
  { &hf_sgp22_pcmpAddress   , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_contactPcmpResponseOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_contactPcmpResponseOk_sequence, hf_index, ett_sgp22_T_contactPcmpResponseOk);

  return offset;
}


static const value_string sgp22_T_contactPcmpResponseError_vals[] = {
  {   2, "profileNotEnabled" },
  {   7, "commandError" },
  {  13, "noLprConfiguration" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_contactPcmpResponseError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_ContactPcmpResponse_vals[] = {
  {   0, "contactPcmpResponseOk" },
  {   1, "contactPcmpResponseError" },
  { 0, NULL }
};

static const ber_choice_t ContactPcmpResponse_choice[] = {
  {   0, &hf_sgp22_contactPcmpResponseOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_contactPcmpResponseOk },
  {   1, &hf_sgp22_contactPcmpResponseError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_contactPcmpResponseError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ContactPcmpResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 ContactPcmpResponse_choice, hf_index, ett_sgp22_ContactPcmpResponse,
                                 NULL);

  return offset;
}


static const value_string sgp22_T_rpmProcessingTerminated_vals[] = {
  {   1, "resultSizeOverflow" },
  {   2, "unknownOrDamagedCommand" },
  {   3, "interruption" },
  {   4, "commandsWithRefreshExceeded" },
  {   5, "commandAfterContactPcmp" },
  {   6, "commandPackageTooLarge" },
  { 0, NULL }
};


static int
dissect_sgp22_T_rpmProcessingTerminated(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_T_rpmCommandResultData_vals[] = {
  {   0, "enableResult" },
  {   1, "disableResult" },
  {   2, "deleteResult" },
  {   3, "listProfileInfoResult" },
  {   4, "updateMetadataResult" },
  {   5, "contactPcmpResult" },
  {   6, "rpmProcessingTerminated" },
  { 0, NULL }
};

static const ber_choice_t T_rpmCommandResultData_choice[] = {
  {   0, &hf_sgp22_enableResult  , BER_CLASS_CON, 49, BER_FLAGS_IMPLTAG, dissect_sgp22_EnableProfileResponse },
  {   1, &hf_sgp22_disableResult , BER_CLASS_CON, 50, BER_FLAGS_IMPLTAG, dissect_sgp22_DisableProfileResponse },
  {   2, &hf_sgp22_deleteResult  , BER_CLASS_CON, 51, BER_FLAGS_IMPLTAG, dissect_sgp22_DeleteProfileResponse },
  {   3, &hf_sgp22_listProfileInfoResult, BER_CLASS_CON, 45, BER_FLAGS_IMPLTAG, dissect_sgp22_ProfileInfoListResponse },
  {   4, &hf_sgp22_updateMetadataResult, BER_CLASS_CON, 42, BER_FLAGS_IMPLTAG, dissect_sgp22_UpdateMetadataResponse },
  {   5, &hf_sgp22_contactPcmpResult, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_ContactPcmpResponse },
  {   6, &hf_sgp22_rpmProcessingTerminated, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_sgp22_T_rpmProcessingTerminated },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_rpmCommandResultData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_rpmCommandResultData_choice, hf_index, ett_sgp22_T_rpmCommandResultData,
                                 NULL);

  return offset;
}


static const ber_sequence_t RpmCommandResult_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_rpmCommandResultData, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_T_rpmCommandResultData },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_RpmCommandResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   RpmCommandResult_sequence, hf_index, ett_sgp22_RpmCommandResult);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_RpmCommandResult_sequence_of[1] = {
  { &hf_sgp22_rpmPackageExecutionResult_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_RpmCommandResult },
};

static int
dissect_sgp22_SEQUENCE_OF_RpmCommandResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_RpmCommandResult_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_RpmCommandResult);

  return offset;
}


static const value_string sgp22_LoadRpmPackageErrorCodeSigned_vals[] = {
  {   2, "invalidSignature" },
  {   5, "invalidTransactionId" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_LoadRpmPackageErrorCodeSigned(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_T_finalResult_01_vals[] = {
  {   0, "rpmPackageExecutionResult" },
  {   1, "loadRpmPackageErrorCodeSigned" },
  { 0, NULL }
};

static const ber_choice_t T_finalResult_01_choice[] = {
  {   0, &hf_sgp22_rpmPackageExecutionResult, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_RpmCommandResult },
  {   1, &hf_sgp22_loadRpmPackageErrorCodeSigned, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_LoadRpmPackageErrorCodeSigned },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_finalResult_01(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_finalResult_01_choice, hf_index, ett_sgp22_T_finalResult_01,
                                 NULL);

  return offset;
}


static const ber_sequence_t LoadRpmPackageResultDataSigned_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_notificationMetadata, BER_CLASS_CON, 47, BER_FLAGS_IMPLTAG, dissect_sgp22_NotificationMetadata },
  { &hf_sgp22_smdpOid       , BER_CLASS_UNI, BER_UNI_TAG_OID, BER_FLAGS_NOOWNTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { &hf_sgp22_finalResult_01, BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_T_finalResult_01 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_LoadRpmPackageResultDataSigned(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   LoadRpmPackageResultDataSigned_sequence, hf_index, ett_sgp22_LoadRpmPackageResultDataSigned);

  return offset;
}


static const ber_sequence_t LoadRpmPackageResultSigned_sequence[] = {
  { &hf_sgp22_loadRpmPackageResultDataSigned, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_LoadRpmPackageResultDataSigned },
  { &hf_sgp22_euiccSignRPR  , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_EuiccSign },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_LoadRpmPackageResultSigned(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   LoadRpmPackageResultSigned_sequence, hf_index, ett_sgp22_LoadRpmPackageResultSigned);

  return offset;
}


static const value_string sgp22_LoadRpmPackageErrorCodeNotSigned_vals[] = {
  {   4, "noSession" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_LoadRpmPackageErrorCodeNotSigned(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t LoadRpmPackageResultNotSigned_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_loadRpmPackageErrorCodeNotSigned, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_sgp22_LoadRpmPackageErrorCodeNotSigned },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_LoadRpmPackageResultNotSigned(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   LoadRpmPackageResultNotSigned_sequence, hf_index, ett_sgp22_LoadRpmPackageResultNotSigned);

  return offset;
}


static const value_string sgp22_LoadRpmPackageResult_U_vals[] = {
  {   0, "loadRpmPackageResultSigned" },
  {   1, "loadRpmPackageResultNotSigned" },
  { 0, NULL }
};

static const ber_choice_t LoadRpmPackageResult_U_choice[] = {
  {   0, &hf_sgp22_loadRpmPackageResultSigned, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_LoadRpmPackageResultSigned },
  {   1, &hf_sgp22_loadRpmPackageResultNotSigned, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_LoadRpmPackageResultNotSigned },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_LoadRpmPackageResult_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 LoadRpmPackageResult_U_choice, hf_index, ett_sgp22_LoadRpmPackageResult_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_LoadRpmPackageResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 68, true, dissect_sgp22_LoadRpmPackageResult_U);

  return offset;
}


static const ber_sequence_t DeleteNotificationForDc_U_sequence[] = {
  { &hf_sgp22_notificationMetadata, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_NotificationMetadata },
  { &hf_sgp22_euiccNotificationSignature, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_EuiccSign },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DeleteNotificationForDc_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DeleteNotificationForDc_U_sequence, hf_index, ett_sgp22_DeleteNotificationForDc_U);

  return offset;
}



static int
dissect_sgp22_DeleteNotificationForDc(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 99, true, dissect_sgp22_DeleteNotificationForDc_U);

  return offset;
}


static int * const CatSupportedClasses_bits[] = {
  &hf_sgp22_CatSupportedClasses_a,
  &hf_sgp22_CatSupportedClasses_b,
  &hf_sgp22_CatSupportedClasses_c,
  &hf_sgp22_CatSupportedClasses_d,
  &hf_sgp22_CatSupportedClasses_e,
  &hf_sgp22_CatSupportedClasses_f,
  &hf_sgp22_CatSupportedClasses_g,
  &hf_sgp22_CatSupportedClasses_h,
  &hf_sgp22_CatSupportedClasses_i,
  &hf_sgp22_CatSupportedClasses_j,
  &hf_sgp22_CatSupportedClasses_k,
  &hf_sgp22_CatSupportedClasses_l,
  &hf_sgp22_CatSupportedClasses_m,
  &hf_sgp22_CatSupportedClasses_n,
  &hf_sgp22_CatSupportedClasses_o,
  &hf_sgp22_CatSupportedClasses_p,
  &hf_sgp22_CatSupportedClasses_q,
  &hf_sgp22_CatSupportedClasses_r,
  &hf_sgp22_CatSupportedClasses_s,
  &hf_sgp22_CatSupportedClasses_t,
  &hf_sgp22_CatSupportedClasses_u,
  &hf_sgp22_CatSupportedClasses_v,
  &hf_sgp22_CatSupportedClasses_w,
  &hf_sgp22_CatSupportedClasses_x,
  &hf_sgp22_CatSupportedClasses_y,
  &hf_sgp22_CatSupportedClasses_z,
  &hf_sgp22_CatSupportedClasses_aa,
  &hf_sgp22_CatSupportedClasses_ab,
  &hf_sgp22_CatSupportedClasses_ac,
  &hf_sgp22_CatSupportedClasses_ad,
  &hf_sgp22_CatSupportedClasses_ae,
  &hf_sgp22_CatSupportedClasses_af,
  &hf_sgp22_CatSupportedClasses_ag,
  &hf_sgp22_CatSupportedClasses_ah,
  &hf_sgp22_CatSupportedClasses_ai,
  &hf_sgp22_CatSupportedClasses_aj,
  &hf_sgp22_CatSupportedClasses_ak,
  &hf_sgp22_CatSupportedClasses_al,
  &hf_sgp22_CatSupportedClasses_am,
  NULL
};

static int
dissect_sgp22_CatSupportedClasses(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    CatSupportedClasses_bits, 39, hf_index, ett_sgp22_CatSupportedClasses,
                                    NULL);

  return offset;
}


static const value_string sgp22_EuiccFormFactorType_vals[] = {
  {   0, "removableEuicc" },
  {   1, "nonRemovableEuicc" },
  { 0, NULL }
};


static int
dissect_sgp22_EuiccFormFactorType(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t DeviceAdditionalFeatureSupport_sequence[] = {
  { &hf_sgp22_naiSupport    , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DeviceAdditionalFeatureSupport(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DeviceAdditionalFeatureSupport_sequence, hf_index, ett_sgp22_DeviceAdditionalFeatureSupport);

  return offset;
}


static const ber_sequence_t DeviceCapabilities_sequence[] = {
  { &hf_sgp22_gsmSupportedRelease, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_utranSupportedRelease, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_cdma2000onexSupportedRelease, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_cdma2000hrpdSupportedRelease, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_cdma2000ehrpdSupportedRelease, BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_eutranEpcSupportedRelease, BER_CLASS_CON, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_contactlessSupportedRelease, BER_CLASS_CON, 6, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_rspCrlSupportedVersion, BER_CLASS_CON, 7, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_nrEpcSupportedRelease, BER_CLASS_CON, 8, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_nr5gcSupportedRelease, BER_CLASS_CON, 9, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_eutran5gcSupportedRelease, BER_CLASS_CON, 10, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_lpaSvn        , BER_CLASS_CON, 11, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_catSupportedClasses, BER_CLASS_CON, 12, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_CatSupportedClasses },
  { &hf_sgp22_euiccFormFactorType, BER_CLASS_CON, 13, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_EuiccFormFactorType },
  { &hf_sgp22_deviceAdditionalFeatureSupport, BER_CLASS_CON, 14, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_DeviceAdditionalFeatureSupport },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DeviceCapabilities(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DeviceCapabilities_sequence, hf_index, ett_sgp22_DeviceCapabilities);

  return offset;
}


static const ber_sequence_t T_preferredLanguages_sequence_of[1] = {
  { &hf_sgp22_preferredLanguages_item, BER_CLASS_UNI, BER_UNI_TAG_UTF8String, BER_FLAGS_NOOWNTAG, dissect_sgp22_UTF8String },
};

static int
dissect_sgp22_T_preferredLanguages(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_preferredLanguages_sequence_of, hf_index, ett_sgp22_T_preferredLanguages);

  return offset;
}


static int * const LpaRspCapability_bits[] = {
  &hf_sgp22_LpaRspCapability_crlStaplingV3Support,
  &hf_sgp22_LpaRspCapability_certChainV3Support,
  &hf_sgp22_LpaRspCapability_apduApiSupport,
  &hf_sgp22_LpaRspCapability_enterpriseCapableDevice,
  &hf_sgp22_LpaRspCapability_lpaProxySupport,
  &hf_sgp22_LpaRspCapability_signedSmdsResponseV3Support,
  &hf_sgp22_LpaRspCapability_euiccCiUpdateSupport,
  &hf_sgp22_LpaRspCapability_eventCheckingSupport,
  &hf_sgp22_LpaRspCapability_pushServiceSupport,
  &hf_sgp22_LpaRspCapability_pendingOperationAlertingSupport,
  NULL
};

static int
dissect_sgp22_LpaRspCapability(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    LpaRspCapability_bits, 10, hf_index, ett_sgp22_LpaRspCapability,
                                    NULL);

  return offset;
}


static const ber_sequence_t DeviceInfo_sequence[] = {
  { &hf_sgp22_tac           , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet4 },
  { &hf_sgp22_deviceCapabilities, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_DeviceCapabilities },
  { &hf_sgp22_imei          , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_Octet8 },
  { &hf_sgp22_preferredLanguages, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_preferredLanguages },
  { &hf_sgp22_deviceTestMode, BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { &hf_sgp22_lpaRspCapability, BER_CLASS_CON, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_LpaRspCapability },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_DeviceInfo(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DeviceInfo_sequence, hf_index, ett_sgp22_DeviceInfo);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_SubjectKeyIdentifier_sequence_of[1] = {
  { &hf_sgp22_euiccCiPKIdListForVerification_item, BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_NOOWNTAG, dissect_pkix1implicit_SubjectKeyIdentifier },
};

static int
dissect_sgp22_SEQUENCE_OF_SubjectKeyIdentifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_SubjectKeyIdentifier_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_SubjectKeyIdentifier);

  return offset;
}


static int * const EuiccRspCapability_bits[] = {
  &hf_sgp22_EuiccRspCapability_additionalProfile,
  &hf_sgp22_EuiccRspCapability_loadCrlSupport,
  &hf_sgp22_EuiccRspCapability_rpmSupport,
  &hf_sgp22_EuiccRspCapability_testProfileSupport,
  &hf_sgp22_EuiccRspCapability_deviceInfoExtensibilitySupport,
  &hf_sgp22_EuiccRspCapability_serviceSpecificDataSupport,
  &hf_sgp22_EuiccRspCapability_hriServerAddressSupport,
  &hf_sgp22_EuiccRspCapability_serviceProviderMessageSupport,
  &hf_sgp22_EuiccRspCapability_lpaProxySupport,
  &hf_sgp22_EuiccRspCapability_enterpriseProfilesSupport,
  &hf_sgp22_EuiccRspCapability_serviceDescriptionSupport,
  &hf_sgp22_EuiccRspCapability_deviceChangeSupport,
  &hf_sgp22_EuiccRspCapability_encryptedDeviceChangeDataSupport,
  &hf_sgp22_EuiccRspCapability_estimatedProfileSizeIndicationSupport,
  &hf_sgp22_EuiccRspCapability_profileSizeInProfilesInfoSupport,
  &hf_sgp22_EuiccRspCapability_crlStaplingV3Support,
  &hf_sgp22_EuiccRspCapability_certChainV3VerificationSupport,
  &hf_sgp22_EuiccRspCapability_signedSmdsResponseV3Support,
  &hf_sgp22_EuiccRspCapability_euiccRspCapInInfo1,
  &hf_sgp22_EuiccRspCapability_osUpdateSupport,
  &hf_sgp22_EuiccRspCapability_cancelForEmptySpnPnSupport,
  &hf_sgp22_EuiccRspCapability_updateNotifConfigInfoSupport,
  &hf_sgp22_EuiccRspCapability_updateMetadataV3Support,
  &hf_sgp22_EuiccRspCapability_v3ObjectsInCtxParamsCASupport,
  &hf_sgp22_EuiccRspCapability_pushServiceRegistrationSupport,
  NULL
};

int
dissect_sgp22_EuiccRspCapability(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    EuiccRspCapability_bits, 25, hf_index, ett_sgp22_EuiccRspCapability,
                                    NULL);

  return offset;
}


static const ber_sequence_t EUICCInfo1_U_sequence[] = {
  { &hf_sgp22_lowestSvn     , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_euiccCiPKIdListForVerification, BER_CLASS_CON, 9, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_SubjectKeyIdentifier },
  { &hf_sgp22_euiccCiPKIdListForSigning, BER_CLASS_CON, 10, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_SubjectKeyIdentifier },
  { &hf_sgp22_euiccCiPKIdListForSigningV3, BER_CLASS_CON, 17, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_SubjectKeyIdentifier },
  { &hf_sgp22_euiccRspCapability, BER_CLASS_CON, 8, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_EuiccRspCapability },
  { &hf_sgp22_highestSvn    , BER_CLASS_CON, 19, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EUICCInfo1_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EUICCInfo1_U_sequence, hf_index, ett_sgp22_EUICCInfo1_U);

  return offset;
}



int
dissect_sgp22_EUICCInfo1(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 32, true, dissect_sgp22_EUICCInfo1_U);

  return offset;
}


static const value_string sgp22_T_euiccCategory_vals[] = {
  {   0, "other" },
  {   1, "basicEuicc" },
  {   2, "mediumEuicc" },
  {   3, "contactlessEuicc" },
  { 0, NULL }
};


static int
dissect_sgp22_T_euiccCategory(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t CertificationDataObject_sequence[] = {
  { &hf_sgp22_platformLabel , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_discoveryBaseURL, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_CertificationDataObject(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CertificationDataObject_sequence, hf_index, ett_sgp22_CertificationDataObject);

  return offset;
}


static int * const T_treProperties_bits[] = {
  &hf_sgp22_T_treProperties_isDiscrete,
  &hf_sgp22_T_treProperties_isIntegrated,
  &hf_sgp22_T_treProperties_usesRemoteMemory,
  NULL
};

static int
dissect_sgp22_T_treProperties(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    T_treProperties_bits, 3, hf_index, ett_sgp22_T_treProperties,
                                    NULL);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_VersionType_sequence_of[1] = {
  { &hf_sgp22_additionalProfilePackageVersions_item, BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_NOOWNTAG, dissect_sgp22_VersionType },
};

static int
dissect_sgp22_SEQUENCE_OF_VersionType(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_VersionType_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_VersionType);

  return offset;
}


static const value_string sgp22_LpaMode_vals[] = {
  {   0, "lpad" },
  {   1, "lpae" },
  { 0, NULL }
};


static int
dissect_sgp22_LpaMode(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}



static int
dissect_sgp22_OCTET_STRING_SIZE_0_32(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   0, 32, hf_index, NULL);

  return offset;
}


static const ber_sequence_t IoTSpecificInfo_sequence[] = {
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_IoTSpecificInfo(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   IoTSpecificInfo_sequence, hf_index, ett_sgp22_IoTSpecificInfo);

  return offset;
}


static const ber_sequence_t EUICCInfo2_U_sequence[] = {
  { &hf_sgp22_baseProfilePackageVersion, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_lowestSvn     , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_euiccFirmwareVersion, BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_extCardResource, BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_uiccCapability, BER_CLASS_CON, 5, BER_FLAGS_IMPLTAG, dissect_sgp22_UICCCapability },
  { &hf_sgp22_ts102241Version, BER_CLASS_CON, 6, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_globalplatformVersion, BER_CLASS_CON, 7, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_euiccRspCapability, BER_CLASS_CON, 8, BER_FLAGS_IMPLTAG, dissect_sgp22_EuiccRspCapability },
  { &hf_sgp22_euiccCiPKIdListForVerification, BER_CLASS_CON, 9, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_SubjectKeyIdentifier },
  { &hf_sgp22_euiccCiPKIdListForSigning, BER_CLASS_CON, 10, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_SubjectKeyIdentifier },
  { &hf_sgp22_euiccCategory , BER_CLASS_CON, 11, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_euiccCategory },
  { &hf_sgp22_forbiddenProfilePolicyRules, BER_CLASS_CON, 25, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_PprIds },
  { &hf_sgp22_ppVersion     , BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_NOOWNTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_sasAcreditationNumber, BER_CLASS_UNI, BER_UNI_TAG_UTF8String, BER_FLAGS_NOOWNTAG, dissect_sgp22_UTF8String_SIZE_0_64 },
  { &hf_sgp22_certificationDataObject, BER_CLASS_CON, 12, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_CertificationDataObject },
  { &hf_sgp22_treProperties , BER_CLASS_CON, 13, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_treProperties },
  { &hf_sgp22_treProductReference, BER_CLASS_CON, 14, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_additionalProfilePackageVersions, BER_CLASS_CON, 15, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_VersionType },
  { &hf_sgp22_lpaMode       , BER_CLASS_CON, 16, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_LpaMode },
  { &hf_sgp22_euiccCiPKIdListForSigningV3, BER_CLASS_CON, 17, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_SubjectKeyIdentifier },
  { &hf_sgp22_additionalEuiccInfo, BER_CLASS_CON, 18, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_0_32 },
  { &hf_sgp22_highestSvn    , BER_CLASS_CON, 19, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_iotSpecificInfo, BER_CLASS_CON, 20, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_IoTSpecificInfo },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EUICCInfo2_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EUICCInfo2_U_sequence, hf_index, ett_sgp22_EUICCInfo2_U);

  return offset;
}



static int
dissect_sgp22_EUICCInfo2(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 34, true, dissect_sgp22_EUICCInfo2_U);

  return offset;
}


static const ber_sequence_t ConfigureISDPRequest_U_sequence[] = {
  { &hf_sgp22_dpProprietaryData, BER_CLASS_CON, 24, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_DpProprietaryData },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ConfigureISDPRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ConfigureISDPRequest_U_sequence, hf_index, ett_sgp22_ConfigureISDPRequest_U);

  return offset;
}



static int
dissect_sgp22_ConfigureISDPRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 36, true, dissect_sgp22_ConfigureISDPRequest_U);

  return offset;
}


static const ber_sequence_t StoreMetadataRequest_U_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_serviceProviderName, BER_CLASS_CON, 17, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_32 },
  { &hf_sgp22_profileName   , BER_CLASS_CON, 18, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_64 },
  { &hf_sgp22_iconType      , BER_CLASS_CON, 19, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_IconType },
  { &hf_sgp22_icon          , BER_CLASS_CON, 20, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_0_1024 },
  { &hf_sgp22_profileClass  , BER_CLASS_CON, 21, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_ProfileClass },
  { &hf_sgp22_notificationConfigurationInfo, BER_CLASS_CON, 22, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_NotificationConfigurationInformation },
  { &hf_sgp22_profileOwner  , BER_CLASS_CON, 23, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OperatorId },
  { &hf_sgp22_profilePolicyRules, BER_CLASS_CON, 25, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_PprIds },
  { &hf_sgp22_serviceSpecificDataStoredInEuicc, BER_CLASS_CON, 34, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VendorSpecificExtension },
  { &hf_sgp22_serviceSpecificDataNotStoredInEuicc, BER_CLASS_CON, 35, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VendorSpecificExtension },
  { &hf_sgp22_rpmConfiguration, BER_CLASS_CON, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_RpmConfiguration },
  { &hf_sgp22_hriServerAddress, BER_CLASS_CON, 27, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_serviceProviderMessage, BER_CLASS_CON, 30, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_LocalisedTextMessage },
  { &hf_sgp22_lprConfiguration, BER_CLASS_CON, 28, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_LprConfiguration },
  { &hf_sgp22_enterpriseConfiguration, BER_CLASS_CON, 29, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_EnterpriseConfiguration },
  { &hf_sgp22_serviceDescription, BER_CLASS_CON, 31, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_ServiceDescription },
  { &hf_sgp22_deviceChangeConfiguration, BER_CLASS_CON, 32, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_DeviceChangeConfiguration },
  { &hf_sgp22_estimatedProfileSize, BER_CLASS_CON, 33, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_StoreMetadataRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   StoreMetadataRequest_U_sequence, hf_index, ett_sgp22_StoreMetadataRequest_U);

  return offset;
}



static int
dissect_sgp22_StoreMetadataRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 37, true, dissect_sgp22_StoreMetadataRequest_U);

  return offset;
}


static const ber_sequence_t ReplaceSessionKeysRequest_U_sequence[] = {
  { &hf_sgp22_initialMacChainingValue, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_ppkEnc        , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_ppkCmac       , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ReplaceSessionKeysRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ReplaceSessionKeysRequest_U_sequence, hf_index, ett_sgp22_ReplaceSessionKeysRequest_U);

  return offset;
}



static int
dissect_sgp22_ReplaceSessionKeysRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 38, true, dissect_sgp22_ReplaceSessionKeysRequest_U);

  return offset;
}


static int * const T_euiccConfiguration_bits[] = {
  &hf_sgp22_T_euiccConfiguration_lpaeUsingCatSupported,
  &hf_sgp22_T_euiccConfiguration_lpaeUsingScwsSupported,
  &hf_sgp22_T_euiccConfiguration_enabledProfile,
  &hf_sgp22_T_euiccConfiguration_lpaeUsingE4Esupported,
  NULL
};

static int
dissect_sgp22_T_euiccConfiguration(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    T_euiccConfiguration_bits, 4, hf_index, ett_sgp22_T_euiccConfiguration,
                                    NULL);

  return offset;
}


static const ber_sequence_t ISDRProprietaryApplicationTemplate_U_sequence[] = {
  { &hf_sgp22_lowestSvn     , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_euiccConfiguration, BER_CLASS_UNI, BER_UNI_TAG_BITSTRING, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_T_euiccConfiguration },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ISDRProprietaryApplicationTemplate_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ISDRProprietaryApplicationTemplate_U_sequence, hf_index, ett_sgp22_ISDRProprietaryApplicationTemplate_U);

  return offset;
}



static int
dissect_sgp22_ISDRProprietaryApplicationTemplate(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_PRI, 0, true, dissect_sgp22_ISDRProprietaryApplicationTemplate_U);

  return offset;
}


static int * const T_lpaeOption_bits[] = {
  &hf_sgp22_T_lpaeOption_activateCatBasedLpae,
  &hf_sgp22_T_lpaeOption_activateScwsBasedLpae,
  NULL
};

static int
dissect_sgp22_T_lpaeOption(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    T_lpaeOption_bits, 2, hf_index, ett_sgp22_T_lpaeOption,
                                    NULL);

  return offset;
}


static const ber_sequence_t LpaeActivationRequest_U_sequence[] = {
  { &hf_sgp22_lpaeOption    , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_lpaeOption },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_LpaeActivationRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   LpaeActivationRequest_U_sequence, hf_index, ett_sgp22_LpaeActivationRequest_U);

  return offset;
}



static int
dissect_sgp22_LpaeActivationRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 66, true, dissect_sgp22_LpaeActivationRequest_U);

  return offset;
}


static const value_string sgp22_T_lpaeActivationResult_vals[] = {
  {   0, "ok" },
  {   1, "notSupported" },
  { 0, NULL }
};


static int
dissect_sgp22_T_lpaeActivationResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t LpaeActivationResponse_U_sequence[] = {
  { &hf_sgp22_lpaeActivationResult, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_lpaeActivationResult },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_LpaeActivationResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   LpaeActivationResponse_U_sequence, hf_index, ett_sgp22_LpaeActivationResponse_U);

  return offset;
}



static int
dissect_sgp22_LpaeActivationResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 66, true, dissect_sgp22_LpaeActivationResponse_U);

  return offset;
}


static const ber_sequence_t EuiccConfiguredDataRequest_U_sequence[] = {
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EuiccConfiguredDataRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EuiccConfiguredDataRequest_U_sequence, hf_index, ett_sgp22_EuiccConfiguredDataRequest_U);

  return offset;
}



static int
dissect_sgp22_EuiccConfiguredDataRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 60, true, dissect_sgp22_EuiccConfiguredDataRequest_U);

  return offset;
}


static const ber_sequence_t T_additionalRootDsAddresses_sequence_of[1] = {
  { &hf_sgp22_additionalRootDsAddresses_item, BER_CLASS_UNI, BER_UNI_TAG_UTF8String, BER_FLAGS_NOOWNTAG, dissect_sgp22_UTF8String },
};

static int
dissect_sgp22_T_additionalRootDsAddresses(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_additionalRootDsAddresses_sequence_of, hf_index, ett_sgp22_T_additionalRootDsAddresses);

  return offset;
}


static const ber_sequence_t T_ciList_item_sequence[] = {
  { &hf_sgp22_ciPKId        , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_pkix1implicit_SubjectKeyIdentifier },
  { &hf_sgp22_ciName        , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_ciList_item(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_ciList_item_sequence, hf_index, ett_sgp22_T_ciList_item);

  return offset;
}


static const ber_sequence_t T_ciList_sequence_of[1] = {
  { &hf_sgp22_ciList_item   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_T_ciList_item },
};

static int
dissect_sgp22_T_ciList(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_ciList_sequence_of, hf_index, ett_sgp22_T_ciList);

  return offset;
}


static const ber_sequence_t EuiccConfiguredDataResponse_U_sequence[] = {
  { &hf_sgp22_defaultDpAddress, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_rootDsAddress , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_additionalRootDsAddresses, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_additionalRootDsAddresses },
  { &hf_sgp22_allowedCiPKId , BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_pkix1implicit_SubjectKeyIdentifier },
  { &hf_sgp22_ciList        , BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_ciList },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EuiccConfiguredDataResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EuiccConfiguredDataResponse_U_sequence, hf_index, ett_sgp22_EuiccConfiguredDataResponse_U);

  return offset;
}



static int
dissect_sgp22_EuiccConfiguredDataResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 60, true, dissect_sgp22_EuiccConfiguredDataResponse_U);

  return offset;
}


static const ber_sequence_t SetDefaultDpAddressRequest_U_sequence[] = {
  { &hf_sgp22_defaultDpAddress, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_allowedCiPKId , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_pkix1implicit_SubjectKeyIdentifier },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SetDefaultDpAddressRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SetDefaultDpAddressRequest_U_sequence, hf_index, ett_sgp22_SetDefaultDpAddressRequest_U);

  return offset;
}



static int
dissect_sgp22_SetDefaultDpAddressRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 63, true, dissect_sgp22_SetDefaultDpAddressRequest_U);

  return offset;
}


static const value_string sgp22_T_setDefaultDpAddressResult_vals[] = {
  {   0, "ok" },
  {   8, "unsupportedCiPKId" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_setDefaultDpAddressResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t SetDefaultDpAddressResponse_U_sequence[] = {
  { &hf_sgp22_setDefaultDpAddressResult, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_setDefaultDpAddressResult },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SetDefaultDpAddressResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SetDefaultDpAddressResponse_U_sequence, hf_index, ett_sgp22_SetDefaultDpAddressResponse_U);

  return offset;
}



static int
dissect_sgp22_SetDefaultDpAddressResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 63, true, dissect_sgp22_SetDefaultDpAddressResponse_U);

  return offset;
}



static int
dissect_sgp22_BOOLEAN(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_boolean(implicit_tag, actx, tree, tvb, offset, hf_index, NULL);

  return offset;
}


static const ber_sequence_t SmdpSigned2_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_ccRequiredFlag, BER_CLASS_UNI, BER_UNI_TAG_BOOLEAN, BER_FLAGS_NOOWNTAG, dissect_sgp22_BOOLEAN },
  { &hf_sgp22_bppEuiccOtpk  , BER_CLASS_APP, 73, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_rpmPending    , BER_CLASS_UNI, BER_UNI_TAG_NULL, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_NULL },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_SmdpSigned2(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SmdpSigned2_sequence, hf_index, ett_sgp22_SmdpSigned2);

  return offset;
}


static const ber_sequence_t PrepareDownloadRequest_U_sequence[] = {
  { &hf_sgp22_smdpSigned2   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned2 },
  { &hf_sgp22_smdpSignature2, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_hashCc        , BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_Octet32 },
  { &hf_sgp22_smdpCertificate, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_Certificate },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_PrepareDownloadRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   PrepareDownloadRequest_U_sequence, hf_index, ett_sgp22_PrepareDownloadRequest_U);

  return offset;
}



static int
dissect_sgp22_PrepareDownloadRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 33, true, dissect_sgp22_PrepareDownloadRequest_U);

  return offset;
}


static const ber_sequence_t EUICCSigned2_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_euiccOtpk     , BER_CLASS_APP, 73, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_hashCc        , BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_Octet32 },
  { &hf_sgp22_additionalInformation, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_VendorSpecificExtension },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EUICCSigned2(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EUICCSigned2_sequence, hf_index, ett_sgp22_EUICCSigned2);

  return offset;
}


static const ber_sequence_t PrepareDownloadResponseOk_sequence[] = {
  { &hf_sgp22_euiccSigned2  , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_EUICCSigned2 },
  { &hf_sgp22_euiccSignature2, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_PrepareDownloadResponseOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   PrepareDownloadResponseOk_sequence, hf_index, ett_sgp22_PrepareDownloadResponseOk);

  return offset;
}


static const value_string sgp22_DownloadErrorCode_vals[] = {
  {   1, "invalidCertificate" },
  {   2, "invalidSignature" },
  {   3, "unsupportedCurve" },
  {   4, "noSession" },
  {   5, "invalidTransactionId" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_DownloadErrorCode(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t PrepareDownloadResponseError_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_downloadErrorCode, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_sgp22_DownloadErrorCode },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_PrepareDownloadResponseError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   PrepareDownloadResponseError_sequence, hf_index, ett_sgp22_PrepareDownloadResponseError);

  return offset;
}


static const value_string sgp22_PrepareDownloadResponse_U_vals[] = {
  {   0, "downloadResponseOk" },
  {   1, "downloadResponseError" },
  { 0, NULL }
};

static const ber_choice_t PrepareDownloadResponse_U_choice[] = {
  {   0, &hf_sgp22_downloadResponseOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_PrepareDownloadResponseOk },
  {   1, &hf_sgp22_downloadResponseError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_PrepareDownloadResponseError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_PrepareDownloadResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 PrepareDownloadResponse_U_choice, hf_index, ett_sgp22_PrepareDownloadResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_PrepareDownloadResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 33, true, dissect_sgp22_PrepareDownloadResponse_U);

  return offset;
}


static const ber_sequence_t GetEuiccChallengeRequest_U_sequence[] = {
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetEuiccChallengeRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetEuiccChallengeRequest_U_sequence, hf_index, ett_sgp22_GetEuiccChallengeRequest_U);

  return offset;
}



static int
dissect_sgp22_GetEuiccChallengeRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 46, true, dissect_sgp22_GetEuiccChallengeRequest_U);

  return offset;
}


static const ber_sequence_t GetEuiccChallengeResponse_U_sequence[] = {
  { &hf_sgp22_euiccChallenge, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet16 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetEuiccChallengeResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetEuiccChallengeResponse_U_sequence, hf_index, ett_sgp22_GetEuiccChallengeResponse_U);

  return offset;
}



static int
dissect_sgp22_GetEuiccChallengeResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 46, true, dissect_sgp22_GetEuiccChallengeResponse_U);

  return offset;
}


static const ber_sequence_t GetEuiccInfo1Request_U_sequence[] = {
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetEuiccInfo1Request_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetEuiccInfo1Request_U_sequence, hf_index, ett_sgp22_GetEuiccInfo1Request_U);

  return offset;
}



static int
dissect_sgp22_GetEuiccInfo1Request(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 32, true, dissect_sgp22_GetEuiccInfo1Request_U);

  return offset;
}


static const ber_sequence_t GetEuiccInfo2Request_U_sequence[] = {
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetEuiccInfo2Request_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetEuiccInfo2Request_U_sequence, hf_index, ett_sgp22_GetEuiccInfo2Request_U);

  return offset;
}



static int
dissect_sgp22_GetEuiccInfo2Request(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 34, true, dissect_sgp22_GetEuiccInfo2Request_U);

  return offset;
}


static const ber_sequence_t ListNotificationRequest_U_sequence[] = {
  { &hf_sgp22_profileManagementOperation, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NotificationEvent },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ListNotificationRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ListNotificationRequest_U_sequence, hf_index, ett_sgp22_ListNotificationRequest_U);

  return offset;
}



static int
dissect_sgp22_ListNotificationRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 40, true, dissect_sgp22_ListNotificationRequest_U);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_NotificationMetadata_sequence_of[1] = {
  { &hf_sgp22_notificationMetadataList_item, BER_CLASS_CON, 47, BER_FLAGS_NOOWNTAG, dissect_sgp22_NotificationMetadata },
};

static int
dissect_sgp22_SEQUENCE_OF_NotificationMetadata(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_NotificationMetadata_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_NotificationMetadata);

  return offset;
}


static const value_string sgp22_T_listNotificationsResultError_vals[] = {
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_listNotificationsResultError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_ListNotificationResponse_U_vals[] = {
  {   0, "notificationMetadataList" },
  {   1, "listNotificationsResultError" },
  { 0, NULL }
};

static const ber_choice_t ListNotificationResponse_U_choice[] = {
  {   0, &hf_sgp22_notificationMetadataList, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_NotificationMetadata },
  {   1, &hf_sgp22_listNotificationsResultError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_listNotificationsResultError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ListNotificationResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 ListNotificationResponse_U_choice, hf_index, ett_sgp22_ListNotificationResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_ListNotificationResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 40, true, dissect_sgp22_ListNotificationResponse_U);

  return offset;
}


static const value_string sgp22_T_searchCriteria_vals[] = {
  {   0, "seqNumber" },
  {   1, "profileManagementOperation" },
  { 0, NULL }
};

static const ber_choice_t T_searchCriteria_choice[] = {
  {   0, &hf_sgp22_seqNumber     , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  {   1, &hf_sgp22_profileManagementOperation, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_NotificationEvent },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_searchCriteria(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_searchCriteria_choice, hf_index, ett_sgp22_T_searchCriteria,
                                 NULL);

  return offset;
}


static const ber_sequence_t RetrieveNotificationsListRequest_U_sequence[] = {
  { &hf_sgp22_searchCriteria, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_searchCriteria },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_RetrieveNotificationsListRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   RetrieveNotificationsListRequest_U_sequence, hf_index, ett_sgp22_RetrieveNotificationsListRequest_U);

  return offset;
}



static int
dissect_sgp22_RetrieveNotificationsListRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 43, true, dissect_sgp22_RetrieveNotificationsListRequest_U);

  return offset;
}


static const ber_sequence_t OtherSignedNotification_sequence[] = {
  { &hf_sgp22_tbsOtherNotification, BER_CLASS_CON, 47, BER_FLAGS_NOOWNTAG, dissect_sgp22_NotificationMetadata },
  { &hf_sgp22_euiccNotificationSignature, BER_CLASS_APP, 55, BER_FLAGS_NOOWNTAG, dissect_sgp22_EuiccSign },
  { &hf_sgp22_euiccCertificate, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_Certificate },
  { &hf_sgp22_nextCertInChain, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_Certificate },
  { &hf_sgp22_otherCertsInChain, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_CertificateChain },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_OtherSignedNotification(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   OtherSignedNotification_sequence, hf_index, ett_sgp22_OtherSignedNotification);

  return offset;
}


static const value_string sgp22_PendingNotification_vals[] = {
  {   0, "profileInstallationResult" },
  {   1, "otherSignedNotification" },
  {   2, "loadRpmPackageResultSigned" },
  { 0, NULL }
};

static const ber_choice_t PendingNotification_choice[] = {
  {   0, &hf_sgp22_profileInstallationResult, BER_CLASS_CON, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_ProfileInstallationResult },
  {   1, &hf_sgp22_otherSignedNotification, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_OtherSignedNotification },
  {   2, &hf_sgp22_loadRpmPackageResultSigned, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_LoadRpmPackageResultSigned },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_PendingNotification(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 PendingNotification_choice, hf_index, ett_sgp22_PendingNotification,
                                 NULL);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_PendingNotification_sequence_of[1] = {
  { &hf_sgp22_notificationList_item, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_PendingNotification },
};

static int
dissect_sgp22_SEQUENCE_OF_PendingNotification(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_PendingNotification_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_PendingNotification);

  return offset;
}


static const value_string sgp22_T_notificationsListResultError_vals[] = {
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_notificationsListResultError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_RetrieveNotificationsListResponse_U_vals[] = {
  {   0, "notificationList" },
  {   1, "notificationsListResultError" },
  { 0, NULL }
};

static const ber_choice_t RetrieveNotificationsListResponse_U_choice[] = {
  {   0, &hf_sgp22_notificationList, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_PendingNotification },
  {   1, &hf_sgp22_notificationsListResultError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_notificationsListResultError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_RetrieveNotificationsListResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 RetrieveNotificationsListResponse_U_choice, hf_index, ett_sgp22_RetrieveNotificationsListResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_RetrieveNotificationsListResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 43, true, dissect_sgp22_RetrieveNotificationsListResponse_U);

  return offset;
}


static const ber_sequence_t NotificationSentRequest_U_sequence[] = {
  { &hf_sgp22_seqNumber     , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_NotificationSentRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   NotificationSentRequest_U_sequence, hf_index, ett_sgp22_NotificationSentRequest_U);

  return offset;
}



static int
dissect_sgp22_NotificationSentRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 48, true, dissect_sgp22_NotificationSentRequest_U);

  return offset;
}


static const value_string sgp22_T_deleteNotificationStatus_vals[] = {
  {   0, "ok" },
  {   1, "nothingToDelete" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_deleteNotificationStatus(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t NotificationSentResponse_U_sequence[] = {
  { &hf_sgp22_deleteNotificationStatus, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_deleteNotificationStatus },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_NotificationSentResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   NotificationSentResponse_U_sequence, hf_index, ett_sgp22_NotificationSentResponse_U);

  return offset;
}



static int
dissect_sgp22_NotificationSentResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 48, true, dissect_sgp22_NotificationSentResponse_U);

  return offset;
}


static const ber_sequence_t T_supportedPushServices_sequence_of[1] = {
  { &hf_sgp22_supportedPushServices_item, BER_CLASS_UNI, BER_UNI_TAG_OID, BER_FLAGS_NOOWNTAG, dissect_sgp22_OBJECT_IDENTIFIER },
};

static int
dissect_sgp22_T_supportedPushServices(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_supportedPushServices_sequence_of, hf_index, ett_sgp22_T_supportedPushServices);

  return offset;
}


static const ber_sequence_t SessionContext_sequence[] = {
  { &hf_sgp22_serverSvn     , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_VersionType },
  { &hf_sgp22_crlStaplingV3Used, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_BOOLEAN },
  { &hf_sgp22_euiccCiPKIdToBeUsedV3, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_pkix1implicit_SubjectKeyIdentifier },
  { &hf_sgp22_supportedPushServices, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_supportedPushServices },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SessionContext(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SessionContext_sequence, hf_index, ett_sgp22_SessionContext);

  return offset;
}


static int * const ServerRspCapability_bits[] = {
  &hf_sgp22_ServerRspCapability_crlStaplingV3Support,
  &hf_sgp22_ServerRspCapability_eventListSigningV3Support,
  &hf_sgp22_ServerRspCapability_pushServiceV3Support,
  &hf_sgp22_ServerRspCapability_cancelForEmptySpnPnSupport,
  &hf_sgp22_ServerRspCapability_cancelForSessionAbortedSupport,
  NULL
};

static int
dissect_sgp22_ServerRspCapability(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    ServerRspCapability_bits, 5, hf_index, ett_sgp22_ServerRspCapability,
                                    NULL);

  return offset;
}


static const ber_sequence_t ServerSigned1_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_euiccChallenge, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet16 },
  { &hf_sgp22_serverAddress , BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_serverChallenge, BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet16 },
  { &hf_sgp22_sessionContext, BER_CLASS_CON, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_SessionContext },
  { &hf_sgp22_serverRspCapability, BER_CLASS_CON, 6, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_ServerRspCapability },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_ServerSigned1(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ServerSigned1_sequence, hf_index, ett_sgp22_ServerSigned1);

  return offset;
}


static int * const OperationType_bits[] = {
  &hf_sgp22_OperationType_profileDownload,
  &hf_sgp22_OperationType_rpm,
  NULL
};

static int
dissect_sgp22_OperationType(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    OperationType_bits, 2, hf_index, ett_sgp22_OperationType,
                                    NULL);

  return offset;
}


static const value_string sgp22_MatchingIdSource_vals[] = {
  {   0, "none" },
  {   1, "activationCode" },
  {   2, "smdsOid" },
  { 0, NULL }
};

static const ber_choice_t MatchingIdSource_choice[] = {
  {   0, &hf_sgp22_none          , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  {   1, &hf_sgp22_activationCode, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  {   2, &hf_sgp22_smdsOid       , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_MatchingIdSource(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 MatchingIdSource_choice, hf_index, ett_sgp22_MatchingIdSource,
                                 NULL);

  return offset;
}


static const ber_sequence_t CtxParamsForCommonAuthentication_sequence[] = {
  { &hf_sgp22_matchingId    , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_deviceInfo    , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_DeviceInfo },
  { &hf_sgp22_operationType , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OperationType },
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_matchingIdSource, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_MatchingIdSource },
  { &hf_sgp22_vendorSpecificExtension, BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VendorSpecificExtension },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CtxParamsForCommonAuthentication(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CtxParamsForCommonAuthentication_sequence, hf_index, ett_sgp22_CtxParamsForCommonAuthentication);

  return offset;
}


static const ber_sequence_t CtxParamsForDeviceChange_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_deviceInfo    , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_DeviceInfo },
  { &hf_sgp22_targetEidValue, BER_CLASS_APP, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_Octet16 },
  { &hf_sgp22_targetTacValue, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_Octet4 },
  { &hf_sgp22_vendorSpecificExtension, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VendorSpecificExtension },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CtxParamsForDeviceChange(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CtxParamsForDeviceChange_sequence, hf_index, ett_sgp22_CtxParamsForDeviceChange);

  return offset;
}


static const ber_sequence_t CtxParamsForProfileRecovery_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_deviceInfo    , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_DeviceInfo },
  { &hf_sgp22_vendorSpecificExtension, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_VendorSpecificExtension },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CtxParamsForProfileRecovery(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CtxParamsForProfileRecovery_sequence, hf_index, ett_sgp22_CtxParamsForProfileRecovery);

  return offset;
}


static const ber_sequence_t CtxParamsForPushServiceRegistration_sequence[] = {
  { &hf_sgp22_selectedPushService, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { &hf_sgp22_pushToken     , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CtxParamsForPushServiceRegistration(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CtxParamsForPushServiceRegistration_sequence, hf_index, ett_sgp22_CtxParamsForPushServiceRegistration);

  return offset;
}


const value_string sgp22_CtxParams1_vals[] = {
  {   0, "ctxParamsForCommonAuthentication" },
  {   1, "ctxParamsForDeviceChange" },
  {   2, "ctxParamsForProfileRecovery" },
  {   3, "ctxParamsForPushServiceRegistration" },
  { 0, NULL }
};

static const ber_choice_t CtxParams1_choice[] = {
  {   0, &hf_sgp22_ctxParamsForCommonAuthentication, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_CtxParamsForCommonAuthentication },
  {   1, &hf_sgp22_ctxParamsForDeviceChange, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_CtxParamsForDeviceChange },
  {   2, &hf_sgp22_ctxParamsForProfileRecovery, BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_CtxParamsForProfileRecovery },
  {   3, &hf_sgp22_ctxParamsForPushServiceRegistration, BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_CtxParamsForPushServiceRegistration },
  { 0, NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_CtxParams1(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 CtxParams1_choice, hf_index, ett_sgp22_CtxParams1,
                                 NULL);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_CertificateList_sequence_of[1] = {
  { &hf_sgp22_crlList_item  , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_CertificateList },
};

static int
dissect_sgp22_SEQUENCE_OF_CertificateList(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_CertificateList_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_CertificateList);

  return offset;
}


static const ber_sequence_t AuthenticateServerRequest_U_sequence[] = {
  { &hf_sgp22_serverSigned1 , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_ServerSigned1 },
  { &hf_sgp22_serverSignature1, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_euiccCiPKIdToBeUsed, BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_pkix1implicit_SubjectKeyIdentifier },
  { &hf_sgp22_serverCertificate, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_Certificate },
  { &hf_sgp22_ctxParams1    , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_CtxParams1 },
  { &hf_sgp22_otherCertsInChain, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_CertificateChain },
  { &hf_sgp22_crlList       , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_CertificateList },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateServerRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateServerRequest_U_sequence, hf_index, ett_sgp22_AuthenticateServerRequest_U);

  return offset;
}



static int
dissect_sgp22_AuthenticateServerRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 56, true, dissect_sgp22_AuthenticateServerRequest_U);

  return offset;
}


static const ber_sequence_t EuiccSigned1_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_serverAddress , BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_serverChallenge, BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet16 },
  { &hf_sgp22_euiccInfo2    , BER_CLASS_CON, 34, BER_FLAGS_IMPLTAG, dissect_sgp22_EUICCInfo2 },
  { &hf_sgp22_ctxParams1    , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_CtxParams1 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EuiccSigned1(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EuiccSigned1_sequence, hf_index, ett_sgp22_EuiccSigned1);

  return offset;
}


static const ber_sequence_t AuthenticateResponseOk_sequence[] = {
  { &hf_sgp22_euiccSigned1  , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_EuiccSigned1 },
  { &hf_sgp22_euiccSignature1, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_euiccCertificate, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_Certificate },
  { &hf_sgp22_nextCertInChain, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_Certificate },
  { &hf_sgp22_otherCertsInChain, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_CertificateChain },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateResponseOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateResponseOk_sequence, hf_index, ett_sgp22_AuthenticateResponseOk);

  return offset;
}


static const value_string sgp22_AuthenticateErrorCode_vals[] = {
  {   1, "invalidCertificate" },
  {   2, "invalidSignature" },
  {   3, "unsupportedCurve" },
  {   4, "noSession" },
  {   5, "invalidOid" },
  {   6, "euiccChallengeMismatch" },
  {   7, "ciPKUnknown" },
  {   8, "transactionIdError" },
  {   9, "missingCrl" },
  {  10, "invalidCrlSignature" },
  {  11, "revokedCert" },
  {  12, "invalidCertOrCrlTime" },
  {  13, "invalidCertOrCrlConfiguration" },
  {  14, "invalidIccid" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_AuthenticateErrorCode(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t AuthenticateResponseError_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_authenticateErrorCode, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_sgp22_AuthenticateErrorCode },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_AuthenticateResponseError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateResponseError_sequence, hf_index, ett_sgp22_AuthenticateResponseError);

  return offset;
}


static const value_string sgp22_AuthenticateServerResponse_U_vals[] = {
  {   0, "authenticateResponseOk" },
  {   1, "authenticateResponseError" },
  { 0, NULL }
};

static const ber_choice_t AuthenticateServerResponse_U_choice[] = {
  {   0, &hf_sgp22_authenticateResponseOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateResponseOk },
  {   1, &hf_sgp22_authenticateResponseError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateResponseError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateServerResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 AuthenticateServerResponse_U_choice, hf_index, ett_sgp22_AuthenticateServerResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_AuthenticateServerResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 56, true, dissect_sgp22_AuthenticateServerResponse_U);

  return offset;
}


const value_string sgp22_CancelSessionReason_vals[] = {
  {   0, "endUserRejection" },
  {   1, "postponed" },
  {   2, "timeout" },
  {   3, "pprNotAllowed" },
  {   4, "metadataMismatch" },
  {   5, "loadBppExecutionError" },
  {  16, "sessionAborted" },
  {  17, "enterpriseProfilesNotSupported" },
  {  18, "enterpriseRulesNotAllowed" },
  {  19, "enterpriseProfileNotAllowed" },
  {  20, "enterpriseOidMismatch" },
  {  21, "enterpriseRulesError" },
  {  22, "enterpriseProfilesOnly" },
  {  23, "lprNotSupported" },
  {  24, "lprNetworkDataNotAllowed" },
  {  25, "emptyProfileOrSpName" },
  {  27, "rpmDisabled" },
  {  28, "invalidRpmPackage" },
  {  29, "loadRpmPackageError" },
  {  30, "operationAbandoned" },
  { 127, "undefinedReason" },
  { 0, NULL }
};


int
dissect_sgp22_CancelSessionReason(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t CancelSessionRequest_U_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_reason        , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_CancelSessionReason },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CancelSessionRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CancelSessionRequest_U_sequence, hf_index, ett_sgp22_CancelSessionRequest_U);

  return offset;
}



static int
dissect_sgp22_CancelSessionRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 65, true, dissect_sgp22_CancelSessionRequest_U);

  return offset;
}


static const ber_sequence_t EuiccCancelSessionSigned_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_smdpOid       , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_OBJECT_IDENTIFIER },
  { &hf_sgp22_reason        , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_CancelSessionReason },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EuiccCancelSessionSigned(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EuiccCancelSessionSigned_sequence, hf_index, ett_sgp22_EuiccCancelSessionSigned);

  return offset;
}


static const ber_sequence_t CancelSessionResponseOk_sequence[] = {
  { &hf_sgp22_euiccCancelSessionSigned, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_EuiccCancelSessionSigned },
  { &hf_sgp22_euiccCancelSessionSignature, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

int
dissect_sgp22_CancelSessionResponseOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CancelSessionResponseOk_sequence, hf_index, ett_sgp22_CancelSessionResponseOk);

  return offset;
}


static const value_string sgp22_T_cancelSessionResponseError_vals[] = {
  {   5, "invalidTransactionId" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_cancelSessionResponseError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_CancelSessionResponse_U_vals[] = {
  {   0, "cancelSessionResponseOk" },
  {   1, "cancelSessionResponseError" },
  { 0, NULL }
};

static const ber_choice_t CancelSessionResponse_U_choice[] = {
  {   0, &hf_sgp22_cancelSessionResponseOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_CancelSessionResponseOk },
  {   1, &hf_sgp22_cancelSessionResponseError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_cancelSessionResponseError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CancelSessionResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 CancelSessionResponse_U_choice, hf_index, ett_sgp22_CancelSessionResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_CancelSessionResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 65, true, dissect_sgp22_CancelSessionResponse_U);

  return offset;
}


static const value_string sgp22_T_searchCriteria_01_vals[] = {
  {   0, "isdpAid" },
  {   1, "iccid" },
  {   2, "profileClass" },
  { 0, NULL }
};

static const ber_choice_t T_searchCriteria_01_choice[] = {
  {   0, &hf_sgp22_isdpAid       , BER_CLASS_APP, 15, BER_FLAGS_IMPLTAG, dissect_sgp22_OctetTo16 },
  {   1, &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  {   2, &hf_sgp22_profileClass  , BER_CLASS_CON, 21, BER_FLAGS_IMPLTAG, dissect_sgp22_ProfileClass },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_searchCriteria_01(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_searchCriteria_01_choice, hf_index, ett_sgp22_T_searchCriteria_01,
                                 NULL);

  return offset;
}


static const ber_sequence_t ProfileInfoListRequest_U_sequence[] = {
  { &hf_sgp22_searchCriteria_01, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_searchCriteria_01 },
  { &hf_sgp22_tagList       , BER_CLASS_APP, 28, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ProfileInfoListRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ProfileInfoListRequest_U_sequence, hf_index, ett_sgp22_ProfileInfoListRequest_U);

  return offset;
}



int
dissect_sgp22_ProfileInfoListRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 45, true, dissect_sgp22_ProfileInfoListRequest_U);

  return offset;
}


static const value_string sgp22_T_profileIdentifier_vals[] = {
  {  15, "isdpAid" },
  {  26, "iccid" },
  { 0, NULL }
};

static const ber_choice_t T_profileIdentifier_choice[] = {
  {  15, &hf_sgp22_isdpAid       , BER_CLASS_APP, 15, BER_FLAGS_IMPLTAG, dissect_sgp22_OctetTo16 },
  {  26, &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_profileIdentifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_profileIdentifier_choice, hf_index, ett_sgp22_T_profileIdentifier,
                                 NULL);

  return offset;
}


static const ber_sequence_t EnableProfileRequest_U_sequence[] = {
  { &hf_sgp22_profileIdentifier, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_profileIdentifier },
  { &hf_sgp22_refreshFlag   , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_BOOLEAN },
  { &hf_sgp22_targetEsimPort, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EnableProfileRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EnableProfileRequest_U_sequence, hf_index, ett_sgp22_EnableProfileRequest_U);

  return offset;
}



static int
dissect_sgp22_EnableProfileRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 49, true, dissect_sgp22_EnableProfileRequest_U);

  return offset;
}


static const value_string sgp22_T_profileIdentifier_01_vals[] = {
  {  15, "isdpAid" },
  {  26, "iccid" },
  { 0, NULL }
};

static const ber_choice_t T_profileIdentifier_01_choice[] = {
  {  15, &hf_sgp22_isdpAid       , BER_CLASS_APP, 15, BER_FLAGS_IMPLTAG, dissect_sgp22_OctetTo16 },
  {  26, &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_profileIdentifier_01(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_profileIdentifier_01_choice, hf_index, ett_sgp22_T_profileIdentifier_01,
                                 NULL);

  return offset;
}


static const ber_sequence_t DisableProfileRequest_U_sequence[] = {
  { &hf_sgp22_profileIdentifier_01, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_profileIdentifier_01 },
  { &hf_sgp22_refreshFlag   , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_BOOLEAN },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DisableProfileRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DisableProfileRequest_U_sequence, hf_index, ett_sgp22_DisableProfileRequest_U);

  return offset;
}



static int
dissect_sgp22_DisableProfileRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 50, true, dissect_sgp22_DisableProfileRequest_U);

  return offset;
}


static const value_string sgp22_DeleteProfileRequest_U_vals[] = {
  {  15, "isdpAid" },
  {  26, "iccid" },
  { 0, NULL }
};

static const ber_choice_t DeleteProfileRequest_U_choice[] = {
  {  15, &hf_sgp22_isdpAid       , BER_CLASS_APP, 15, BER_FLAGS_IMPLTAG, dissect_sgp22_OctetTo16 },
  {  26, &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DeleteProfileRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 DeleteProfileRequest_U_choice, hf_index, ett_sgp22_DeleteProfileRequest_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_DeleteProfileRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 51, true, dissect_sgp22_DeleteProfileRequest_U);

  return offset;
}


static int * const T_resetOptions_bits[] = {
  &hf_sgp22_T_resetOptions_deleteOperationalProfiles,
  &hf_sgp22_T_resetOptions_deleteFieldLoadedTestProfiles,
  &hf_sgp22_T_resetOptions_resetDefaultSmdpAddress,
  &hf_sgp22_T_resetOptions_deletePreLoadedTestProfiles,
  &hf_sgp22_T_resetOptions_deleteProvisioningProfiles,
  NULL
};

static int
dissect_sgp22_T_resetOptions(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    T_resetOptions_bits, 5, hf_index, ett_sgp22_T_resetOptions,
                                    NULL);

  return offset;
}


static const ber_sequence_t EuiccMemoryResetRequest_U_sequence[] = {
  { &hf_sgp22_resetOptions  , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_T_resetOptions },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EuiccMemoryResetRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EuiccMemoryResetRequest_U_sequence, hf_index, ett_sgp22_EuiccMemoryResetRequest_U);

  return offset;
}



static int
dissect_sgp22_EuiccMemoryResetRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 52, true, dissect_sgp22_EuiccMemoryResetRequest_U);

  return offset;
}


static const value_string sgp22_T_resetResult_vals[] = {
  {   0, "ok" },
  {   1, "nothingToDelete" },
  {   5, "catBusy" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_resetResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t EuiccMemoryResetResponse_U_sequence[] = {
  { &hf_sgp22_resetResult   , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_resetResult },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EuiccMemoryResetResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EuiccMemoryResetResponse_U_sequence, hf_index, ett_sgp22_EuiccMemoryResetResponse_U);

  return offset;
}



static int
dissect_sgp22_EuiccMemoryResetResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 52, true, dissect_sgp22_EuiccMemoryResetResponse_U);

  return offset;
}


static const ber_sequence_t GetEuiccDataRequest_U_sequence[] = {
  { &hf_sgp22_tagList_01    , BER_CLASS_APP, 28, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet1 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetEuiccDataRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetEuiccDataRequest_U_sequence, hf_index, ett_sgp22_GetEuiccDataRequest_U);

  return offset;
}



static int
dissect_sgp22_GetEuiccDataRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 62, true, dissect_sgp22_GetEuiccDataRequest_U);

  return offset;
}


static const ber_sequence_t GetEuiccDataResponse_U_sequence[] = {
  { &hf_sgp22_eidValue      , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet16 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetEuiccDataResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetEuiccDataResponse_U_sequence, hf_index, ett_sgp22_GetEuiccDataResponse_U);

  return offset;
}



static int
dissect_sgp22_GetEuiccDataResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 62, true, dissect_sgp22_GetEuiccDataResponse_U);

  return offset;
}


static const ber_sequence_t SetNicknameRequest_U_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_profileNickname, BER_CLASS_CON, 16, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_64 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SetNicknameRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SetNicknameRequest_U_sequence, hf_index, ett_sgp22_SetNicknameRequest_U);

  return offset;
}



static int
dissect_sgp22_SetNicknameRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 41, true, dissect_sgp22_SetNicknameRequest_U);

  return offset;
}


static const value_string sgp22_T_setNicknameResult_vals[] = {
  {   0, "ok" },
  {   1, "iccidNotFound" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_setNicknameResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t SetNicknameResponse_U_sequence[] = {
  { &hf_sgp22_setNicknameResult, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_setNicknameResult },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SetNicknameResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SetNicknameResponse_U_sequence, hf_index, ett_sgp22_SetNicknameResponse_U);

  return offset;
}



static int
dissect_sgp22_SetNicknameResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 41, true, dissect_sgp22_SetNicknameResponse_U);

  return offset;
}


static const ber_sequence_t GetRatRequest_U_sequence[] = {
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetRatRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetRatRequest_U_sequence, hf_index, ett_sgp22_GetRatRequest_U);

  return offset;
}



static int
dissect_sgp22_GetRatRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 67, true, dissect_sgp22_GetRatRequest_U);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_OperatorId_sequence_of[1] = {
  { &hf_sgp22_allowedOperators_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_OperatorId },
};

static int
dissect_sgp22_SEQUENCE_OF_OperatorId(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_OperatorId_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_OperatorId);

  return offset;
}


static int * const T_pprFlags_bits[] = {
  &hf_sgp22_T_pprFlags_consentRequired,
  NULL
};

static int
dissect_sgp22_T_pprFlags(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    T_pprFlags_bits, 1, hf_index, ett_sgp22_T_pprFlags,
                                    NULL);

  return offset;
}


static const ber_sequence_t ProfilePolicyAuthorisationRule_sequence[] = {
  { &hf_sgp22_pprIds        , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_PprIds },
  { &hf_sgp22_allowedOperators, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_OperatorId },
  { &hf_sgp22_pprFlags      , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_T_pprFlags },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ProfilePolicyAuthorisationRule(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ProfilePolicyAuthorisationRule_sequence, hf_index, ett_sgp22_ProfilePolicyAuthorisationRule);

  return offset;
}


static const ber_sequence_t RulesAuthorisationTable_sequence_of[1] = {
  { &hf_sgp22_RulesAuthorisationTable_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_ProfilePolicyAuthorisationRule },
};

int
dissect_sgp22_RulesAuthorisationTable(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      RulesAuthorisationTable_sequence_of, hf_index, ett_sgp22_RulesAuthorisationTable);

  return offset;
}


static const ber_sequence_t GetRatResponse_U_sequence[] = {
  { &hf_sgp22_rat           , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_RulesAuthorisationTable },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetRatResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetRatResponse_U_sequence, hf_index, ett_sgp22_GetRatResponse_U);

  return offset;
}



static int
dissect_sgp22_GetRatResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 67, true, dissect_sgp22_GetRatResponse_U);

  return offset;
}


static const ber_sequence_t MetadataUpdateEnabledProfile_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_tagList       , BER_CLASS_APP, 28, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_MetadataUpdateEnabledProfile(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   MetadataUpdateEnabledProfile_sequence, hf_index, ett_sgp22_MetadataUpdateEnabledProfile);

  return offset;
}


static const value_string sgp22_ServerWithPendingOperation_vals[] = {
  {   0, "pollingAddress" },
  {   1, "rootSmds" },
  {   2, "defaultSmdp" },
  {   3, "explicitAddress" },
  { 0, NULL }
};

static const ber_choice_t ServerWithPendingOperation_choice[] = {
  {   0, &hf_sgp22_pollingAddress_01, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  {   1, &hf_sgp22_rootSmds      , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  {   2, &hf_sgp22_defaultSmdp   , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  {   3, &hf_sgp22_explicitAddress, BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ServerWithPendingOperation(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 ServerWithPendingOperation_choice, hf_index, ett_sgp22_ServerWithPendingOperation,
                                 NULL);

  return offset;
}


static const value_string sgp22_AlertData_U_vals[] = {
  {   0, "metadataUpdateEnabledProfile" },
  {   1, "pendingOperationAlert" },
  { 0, NULL }
};

static const ber_choice_t AlertData_U_choice[] = {
  {   0, &hf_sgp22_metadataUpdateEnabledProfile, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_MetadataUpdateEnabledProfile },
  {   1, &hf_sgp22_pendingOperationAlert, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_ServerWithPendingOperation },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AlertData_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 AlertData_U_choice, hf_index, ett_sgp22_AlertData_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_AlertData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 74, true, dissect_sgp22_AlertData_U);

  return offset;
}



static int
dissect_sgp22_OCTET_STRING_SIZE_32(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   32, 32, hf_index, NULL);

  return offset;
}


static const ber_sequence_t T_hashedIccids_sequence_of[1] = {
  { &hf_sgp22_hashedIccids_item, BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_NOOWNTAG, dissect_sgp22_OCTET_STRING_SIZE_32 },
};

static int
dissect_sgp22_T_hashedIccids(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_hashedIccids_sequence_of, hf_index, ett_sgp22_T_hashedIccids);

  return offset;
}



static int
dissect_sgp22_OCTET_STRING_SIZE_8_16(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   8, 16, hf_index, NULL);

  return offset;
}


static const ber_sequence_t EventRecordV3_sequence[] = {
  { &hf_sgp22_eventId       , BER_CLASS_UNI, BER_UNI_TAG_UTF8String, BER_FLAGS_NOOWNTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_rspServerAddress, BER_CLASS_UNI, BER_UNI_TAG_UTF8String, BER_FLAGS_NOOWNTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_eventType     , BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_sgp22_INTEGER },
  { &hf_sgp22_hashedIccids  , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_T_hashedIccids },
  { &hf_sgp22_salt          , BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_OCTET_STRING_SIZE_8_16 },
  { &hf_sgp22_serviceProviderName, BER_CLASS_CON, 17, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_32 },
  { &hf_sgp22_operatorId    , BER_CLASS_CON, 23, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OperatorId },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EventRecordV3(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EventRecordV3_sequence, hf_index, ett_sgp22_EventRecordV3);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_EventRecordV3_sequence_of[1] = {
  { &hf_sgp22_eventEntries_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_EventRecordV3 },
};

static int
dissect_sgp22_SEQUENCE_OF_EventRecordV3(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_EventRecordV3_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_EventRecordV3);

  return offset;
}



static int
dissect_sgp22_OCTET_STRING_SIZE_16_32(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   16, 32, hf_index, NULL);

  return offset;
}



static int
dissect_sgp22_GeneralizedTime(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_GeneralizedTime(implicit_tag, actx, tree, tvb, offset, hf_index);

  return offset;
}


static const ber_sequence_t T_eventList_sequence[] = {
  { &hf_sgp22_eventEntries  , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_EventRecordV3 },
  { &hf_sgp22_ecId          , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_16_32 },
  { &hf_sgp22_pushServiceRefreshTime, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_GeneralizedTime },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_eventList(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_eventList_sequence, hf_index, ett_sgp22_T_eventList);

  return offset;
}


static const ber_sequence_t T_pushServiceRegistrationResult_sequence[] = {
  { &hf_sgp22_pushServiceRefreshTime, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_GeneralizedTime },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_pushServiceRegistrationResult(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_pushServiceRegistrationResult_sequence, hf_index, ett_sgp22_T_pushServiceRegistrationResult);

  return offset;
}


static const value_string sgp22_T_requestSpecificData_vals[] = {
  {   0, "eventList" },
  {   1, "pushServiceRegistrationResult" },
  { 0, NULL }
};

static const ber_choice_t T_requestSpecificData_choice[] = {
  {   0, &hf_sgp22_eventList     , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_eventList },
  {   1, &hf_sgp22_pushServiceRegistrationResult, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_pushServiceRegistrationResult },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_requestSpecificData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_requestSpecificData_choice, hf_index, ett_sgp22_T_requestSpecificData,
                                 NULL);

  return offset;
}


static const ber_sequence_t SmdsSigned2_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_requestSpecificData, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_T_requestSpecificData },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SmdsSigned2(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SmdsSigned2_sequence, hf_index, ett_sgp22_SmdsSigned2);

  return offset;
}


static const ber_sequence_t VerifySmdsResponseRequest_U_sequence[] = {
  { &hf_sgp22_smdsSigned2   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdsSigned2 },
  { &hf_sgp22_smdsSignature2, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_VerifySmdsResponseRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   VerifySmdsResponseRequest_U_sequence, hf_index, ett_sgp22_VerifySmdsResponseRequest_U);

  return offset;
}



static int
dissect_sgp22_VerifySmdsResponseRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 69, true, dissect_sgp22_VerifySmdsResponseRequest_U);

  return offset;
}


static const value_string sgp22_T_verifySmdsResponseError_vals[] = {
  {   2, "invalidSignature" },
  {   4, "noSession" },
  {   5, "invalidTransactionId" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_verifySmdsResponseError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_VerifySmdsResponseResponse_U_vals[] = {
  {   0, "verifySmdsResponseOk" },
  {   1, "verifySmdsResponseError" },
  { 0, NULL }
};

static const ber_choice_t VerifySmdsResponseResponse_U_choice[] = {
  {   0, &hf_sgp22_verifySmdsResponseOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  {   1, &hf_sgp22_verifySmdsResponseError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_verifySmdsResponseError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_VerifySmdsResponseResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 VerifySmdsResponseResponse_U_choice, hf_index, ett_sgp22_VerifySmdsResponseResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_VerifySmdsResponseResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 69, true, dissect_sgp22_VerifySmdsResponseResponse_U);

  return offset;
}


static const ber_sequence_t SmdpSigned3_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_rpmPackage    , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_RpmPackage },
  { &hf_sgp22_rpmPending    , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SmdpSigned3(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SmdpSigned3_sequence, hf_index, ett_sgp22_SmdpSigned3);

  return offset;
}


static const ber_sequence_t LoadRpmPackageRequest_U_sequence[] = {
  { &hf_sgp22_smdpSigned3   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned3 },
  { &hf_sgp22_smdpSignature3, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_targetEsimPort, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_INTEGER },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_LoadRpmPackageRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   LoadRpmPackageRequest_U_sequence, hf_index, ett_sgp22_LoadRpmPackageRequest_U);

  return offset;
}



static int
dissect_sgp22_LoadRpmPackageRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 68, true, dissect_sgp22_LoadRpmPackageRequest_U);

  return offset;
}


static const ber_sequence_t SmdpSigned4_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_ccRequiredFlag, BER_CLASS_UNI, BER_UNI_TAG_BOOLEAN, BER_FLAGS_NOOWNTAG, dissect_sgp22_BOOLEAN },
  { &hf_sgp22_activationCodeForProfileRecovery, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_255 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SmdpSigned4(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SmdpSigned4_sequence, hf_index, ett_sgp22_SmdpSigned4);

  return offset;
}


static const ber_sequence_t PrepareDeviceChangeRequest_U_sequence[] = {
  { &hf_sgp22_smdpSigned4   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned4 },
  { &hf_sgp22_smdpSignature4, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_hashCc        , BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_Octet32 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_PrepareDeviceChangeRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   PrepareDeviceChangeRequest_U_sequence, hf_index, ett_sgp22_PrepareDeviceChangeRequest_U);

  return offset;
}



static int
dissect_sgp22_PrepareDeviceChangeRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 77, true, dissect_sgp22_PrepareDeviceChangeRequest_U);

  return offset;
}


static const ber_sequence_t EUICCSigned3_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_eacEuiccOtpk  , BER_CLASS_APP, 73, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_hashCc        , BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_Octet32 },
  { &hf_sgp22_additionalInformation, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_VendorSpecificExtension },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EUICCSigned3(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EUICCSigned3_sequence, hf_index, ett_sgp22_EUICCSigned3);

  return offset;
}


static const ber_sequence_t PrepareDeviceChangeResponseOk_sequence[] = {
  { &hf_sgp22_euiccSigned3  , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_EUICCSigned3 },
  { &hf_sgp22_euiccSignature3, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_PrepareDeviceChangeResponseOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   PrepareDeviceChangeResponseOk_sequence, hf_index, ett_sgp22_PrepareDeviceChangeResponseOk);

  return offset;
}


static const ber_sequence_t PrepareDeviceChangeResponseError_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_downloadErrorCode, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_sgp22_DownloadErrorCode },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_PrepareDeviceChangeResponseError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   PrepareDeviceChangeResponseError_sequence, hf_index, ett_sgp22_PrepareDeviceChangeResponseError);

  return offset;
}


static const value_string sgp22_PrepareDeviceChangeResponse_U_vals[] = {
  {   0, "prepareDeviceChangeResponseOk" },
  {   1, "prepareDeviceChangeResponseError" },
  { 0, NULL }
};

static const ber_choice_t PrepareDeviceChangeResponse_U_choice[] = {
  {   0, &hf_sgp22_prepareDeviceChangeResponseOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_PrepareDeviceChangeResponseOk },
  {   1, &hf_sgp22_prepareDeviceChangeResponseError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_PrepareDeviceChangeResponseError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_PrepareDeviceChangeResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 PrepareDeviceChangeResponse_U_choice, hf_index, ett_sgp22_PrepareDeviceChangeResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_PrepareDeviceChangeResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 77, true, dissect_sgp22_PrepareDeviceChangeResponse_U);

  return offset;
}


static const ber_sequence_t DeviceChangeData_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_NOOWNTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_activationCodeForDc, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_255 },
  { &hf_sgp22_deleteOldProfile, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { &hf_sgp22_deleteNotificationForDcSupport, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { &hf_sgp22_notificationAddress, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_profileRecoverySupport, BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { &hf_sgp22_profileRecoveryValidityPeriod, BER_CLASS_CON, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_GeneralizedTime },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DeviceChangeData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DeviceChangeData_sequence, hf_index, ett_sgp22_DeviceChangeData);

  return offset;
}


static const ber_sequence_t T_sequenceOf87_sequence_of[1] = {
  { &hf_sgp22_sequenceOf87_item, BER_CLASS_CON, 7, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
};

static int
dissect_sgp22_T_sequenceOf87(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_sequenceOf87_sequence_of, hf_index, ett_sgp22_T_sequenceOf87);

  return offset;
}


static const ber_sequence_t EncryptedDeviceChangeData_sequence[] = {
  { &hf_sgp22_controlRefTemplate, BER_CLASS_CON, 6, BER_FLAGS_IMPLTAG, dissect_sgp22_ControlRefTemplate },
  { &hf_sgp22_eacSmdpOtpk   , BER_CLASS_APP, 73, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_sequenceOf87  , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_sequenceOf87 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EncryptedDeviceChangeData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EncryptedDeviceChangeData_sequence, hf_index, ett_sgp22_EncryptedDeviceChangeData);

  return offset;
}


static const value_string sgp22_DeviceChangeResponse_vals[] = {
  {   0, "deviceChangeData" },
  {   1, "encryptedDeviceChangeData" },
  { 0, NULL }
};

static const ber_choice_t DeviceChangeResponse_choice[] = {
  {   0, &hf_sgp22_deviceChangeData, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_DeviceChangeData },
  {   1, &hf_sgp22_encryptedDeviceChangeData, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_EncryptedDeviceChangeData },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_DeviceChangeResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 DeviceChangeResponse_choice, hf_index, ett_sgp22_DeviceChangeResponse,
                                 NULL);

  return offset;
}


static const ber_sequence_t SmdpSigned5_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_deviceChangeResponse, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_DeviceChangeResponse },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SmdpSigned5(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SmdpSigned5_sequence, hf_index, ett_sgp22_SmdpSigned5);

  return offset;
}


static const ber_sequence_t VerifyDeviceChangeRequest_U_sequence[] = {
  { &hf_sgp22_smdpSigned5   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned5 },
  { &hf_sgp22_smdpSignature5, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_VerifyDeviceChangeRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   VerifyDeviceChangeRequest_U_sequence, hf_index, ett_sgp22_VerifyDeviceChangeRequest_U);

  return offset;
}



static int
dissect_sgp22_VerifyDeviceChangeRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 75, true, dissect_sgp22_VerifyDeviceChangeRequest_U);

  return offset;
}


static const value_string sgp22_T_verifyDeviceChangeError_vals[] = {
  {   2, "invalidSignature" },
  {   3, "disallowedByPolicy" },
  {   4, "noSession" },
  {   5, "invalidTransactionId" },
  {   6, "unsupportedCrtValues" },
  {   7, "invalidData" },
  {   8, "profileNotInDisabledState" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_verifyDeviceChangeError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_VerifyDeviceChangeResponse_U_vals[] = {
  {   0, "verifyDeviceChangeOk" },
  {   1, "verifyDeviceChangeError" },
  { 0, NULL }
};

static const ber_choice_t VerifyDeviceChangeResponse_U_choice[] = {
  {   0, &hf_sgp22_verifyDeviceChangeOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_DeviceChangeData },
  {   1, &hf_sgp22_verifyDeviceChangeError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_verifyDeviceChangeError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_VerifyDeviceChangeResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 VerifyDeviceChangeResponse_U_choice, hf_index, ett_sgp22_VerifyDeviceChangeResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_VerifyDeviceChangeResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 75, true, dissect_sgp22_VerifyDeviceChangeResponse_U);

  return offset;
}



static int
dissect_sgp22_OCTET_STRING_SIZE_1_16(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_octet_string(implicit_tag, actx, tree, tvb, offset,
                                                   1, 16, hf_index, NULL);

  return offset;
}


static const ber_sequence_t T_retryData_sequence[] = {
  { &hf_sgp22_retryDelay    , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { &hf_sgp22_dcSessionId   , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_1_16 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_retryData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_retryData_sequence, hf_index, ett_sgp22_T_retryData);

  return offset;
}


static const value_string sgp22_T_requestSpecificData_01_vals[] = {
  {   0, "retryData" },
  { 0, NULL }
};

static const ber_choice_t T_requestSpecificData_01_choice[] = {
  {   0, &hf_sgp22_retryData     , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_retryData },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_requestSpecificData_01(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_requestSpecificData_01_choice, hf_index, ett_sgp22_T_requestSpecificData_01,
                                 NULL);

  return offset;
}


static const ber_sequence_t SmdpSigned6_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_requestSpecificData_01, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_T_requestSpecificData_01 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_SmdpSigned6(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   SmdpSigned6_sequence, hf_index, ett_sgp22_SmdpSigned6);

  return offset;
}


static const ber_sequence_t VerifySmdpResponseRequest_U_sequence[] = {
  { &hf_sgp22_smdpSigned6   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned6 },
  { &hf_sgp22_smdpSignature6, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_VerifySmdpResponseRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   VerifySmdpResponseRequest_U_sequence, hf_index, ett_sgp22_VerifySmdpResponseRequest_U);

  return offset;
}



static int
dissect_sgp22_VerifySmdpResponseRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 96, true, dissect_sgp22_VerifySmdpResponseRequest_U);

  return offset;
}


static const value_string sgp22_T_verifySmdpResponseError_vals[] = {
  {   2, "invalidSignature" },
  {   4, "noSession" },
  {   5, "invalidTransactionId" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_verifySmdpResponseError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_VerifySmdpResponseResponse_U_vals[] = {
  {   0, "verifySmdpResponseOk" },
  {   1, "verifySmdpResponseError" },
  { 0, NULL }
};

static const ber_choice_t VerifySmdpResponseResponse_U_choice[] = {
  {   0, &hf_sgp22_verifySmdpResponseOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  {   1, &hf_sgp22_verifySmdpResponseError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_verifySmdpResponseError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_VerifySmdpResponseResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 VerifySmdpResponseResponse_U_choice, hf_index, ett_sgp22_VerifySmdpResponseResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_VerifySmdpResponseResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 96, true, dissect_sgp22_VerifySmdpResponseResponse_U);

  return offset;
}


static const ber_sequence_t VerifyProfileRecoveryRequest_U_sequence[] = {
  { &hf_sgp22_smdpSigned4   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned4 },
  { &hf_sgp22_smdpSignature4, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_VerifyProfileRecoveryRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   VerifyProfileRecoveryRequest_U_sequence, hf_index, ett_sgp22_VerifyProfileRecoveryRequest_U);

  return offset;
}



static int
dissect_sgp22_VerifyProfileRecoveryRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 98, true, dissect_sgp22_VerifyProfileRecoveryRequest_U);

  return offset;
}


static const value_string sgp22_T_verifyProfileRecoveryError_vals[] = {
  {   2, "invalidSignature" },
  {   4, "noSession" },
  {   5, "invalidTransactionId" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_verifyProfileRecoveryError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_VerifyProfileRecoveryResponse_U_vals[] = {
  {   0, "verifyProfileRecoveryOk" },
  {   1, "verifyProfileRecoveryError" },
  { 0, NULL }
};

static const ber_choice_t VerifyProfileRecoveryResponse_U_choice[] = {
  {   0, &hf_sgp22_verifyProfileRecoveryOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  {   1, &hf_sgp22_verifyProfileRecoveryError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_verifyProfileRecoveryError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_VerifyProfileRecoveryResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 VerifyProfileRecoveryResponse_U_choice, hf_index, ett_sgp22_VerifyProfileRecoveryResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_VerifyProfileRecoveryResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 98, true, dissect_sgp22_VerifyProfileRecoveryResponse_U);

  return offset;
}


static const ber_sequence_t T_startDownload_sequence[] = {
  { &hf_sgp22_activationCode_01, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_255 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_startDownload(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_startDownload_sequence, hf_index, ett_sgp22_T_startDownload);

  return offset;
}



static int
dissect_sgp22_UTF8String_SIZE_4_8(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_UTF8String,
                                                        actx, tree, tvb, offset,
                                                        4, 8, hf_index, NULL);

  return offset;
}


static const ber_sequence_t T_confirmDownload_sequence[] = {
  { &hf_sgp22_enable_01     , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { &hf_sgp22_confirmationCode, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_pinCode       , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_4_8 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_confirmDownload(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_confirmDownload_sequence, hf_index, ett_sgp22_T_confirmDownload);

  return offset;
}


static const ber_sequence_t T_enableProfile_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_enableProfile(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_enableProfile_sequence, hf_index, ett_sgp22_T_enableProfile);

  return offset;
}


static const ber_sequence_t T_disableProfile_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_disableProfile(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_disableProfile_sequence, hf_index, ett_sgp22_T_disableProfile);

  return offset;
}


static const ber_sequence_t T_deleteProfile_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_pinCode       , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_4_8 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_deleteProfile(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_deleteProfile_sequence, hf_index, ett_sgp22_T_deleteProfile);

  return offset;
}


static const ber_sequence_t T_euiccMemReset_sequence[] = {
  { &hf_sgp22_pinCode       , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_4_8 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_euiccMemReset(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_euiccMemReset_sequence, hf_index, ett_sgp22_T_euiccMemReset);

  return offset;
}



static int
dissect_sgp22_UTF8String_SIZE_9_17(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_UTF8String,
                                                        actx, tree, tvb, offset,
                                                        9, 17, hf_index, NULL);

  return offset;
}


static const ber_sequence_t T_pollRpmPackage_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_pollRpmPackage(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_pollRpmPackage_sequence, hf_index, ett_sgp22_T_pollRpmPackage);

  return offset;
}


static const ber_sequence_t T_confirmRpmPackage_sequence[] = {
  { &hf_sgp22_pinCode       , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_4_8 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_confirmRpmPackage(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_confirmRpmPackage_sequence, hf_index, ett_sgp22_T_confirmRpmPackage);

  return offset;
}


static const value_string sgp22_E4ERequest_U_vals[] = {
  {   0, "startDownload" },
  {   1, "confirmDownload" },
  {   2, "listProfiles" },
  {   3, "enableProfile" },
  {   4, "disableProfile" },
  {   5, "deleteProfile" },
  {   6, "euiccMemReset" },
  {   7, "changeConfirmationPin" },
  {   8, "setRpmAllow" },
  {   9, "pollRpmPackage" },
  {  10, "confirmRpmPackage" },
  {  11, "cancelSession" },
  { 0, NULL }
};

static const ber_choice_t E4ERequest_U_choice[] = {
  {   0, &hf_sgp22_startDownload , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_startDownload },
  {   1, &hf_sgp22_confirmDownload, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_confirmDownload },
  {   2, &hf_sgp22_listProfiles  , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  {   3, &hf_sgp22_enableProfile , BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_T_enableProfile },
  {   4, &hf_sgp22_disableProfile, BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_sgp22_T_disableProfile },
  {   5, &hf_sgp22_deleteProfile , BER_CLASS_CON, 5, BER_FLAGS_IMPLTAG, dissect_sgp22_T_deleteProfile },
  {   6, &hf_sgp22_euiccMemReset , BER_CLASS_CON, 6, BER_FLAGS_IMPLTAG, dissect_sgp22_T_euiccMemReset },
  {   7, &hf_sgp22_changeConfirmationPin, BER_CLASS_CON, 7, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_9_17 },
  {   8, &hf_sgp22_setRpmAllow   , BER_CLASS_CON, 8, BER_FLAGS_IMPLTAG, dissect_sgp22_BOOLEAN },
  {   9, &hf_sgp22_pollRpmPackage, BER_CLASS_CON, 9, BER_FLAGS_IMPLTAG, dissect_sgp22_T_pollRpmPackage },
  {  10, &hf_sgp22_confirmRpmPackage, BER_CLASS_CON, 10, BER_FLAGS_IMPLTAG, dissect_sgp22_T_confirmRpmPackage },
  {  11, &hf_sgp22_cancelSession , BER_CLASS_CON, 11, BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_E4ERequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 E4ERequest_U_choice, hf_index, ett_sgp22_E4ERequest_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_E4ERequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_PRI, 4, true, dissect_sgp22_E4ERequest_U);

  return offset;
}


static const value_string sgp22_E4EResultCode_vals[] = {
  {   0, "success" },
  {   1, "errorBusy" },
  {   2, "errorComm" },
  {   3, "errorAuth" },
  {   4, "errorNoProfile" },
  {   5, "errorEligibility" },
  {   6, "errorInstall" },
  {   7, "errorPin" },
  {   8, "errorProfileRef" },
  {   9, "errorAlreadyEnabled" },
  {  10, "errorAlreadyDisabled" },
  {  11, "errorConfirmationCode" },
  {  12, "errorRpmDisabled" },
  {  13, "errorProfileDoesNotExist" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_E4EResultCode(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t T_startDownloadResponse_sequence[] = {
  { &hf_sgp22_serviceProviderName, BER_CLASS_CON, 17, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_32 },
  { &hf_sgp22_profileName   , BER_CLASS_CON, 18, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_64 },
  { &hf_sgp22_ccRequired    , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_startDownloadResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_startDownloadResponse_sequence, hf_index, ett_sgp22_T_startDownloadResponse);

  return offset;
}


static const ber_sequence_t T_listProfilesResponse_item_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { &hf_sgp22_profileState  , BER_CLASS_CON, 112, BER_FLAGS_IMPLTAG, dissect_sgp22_ProfileState },
  { &hf_sgp22_serviceProviderName, BER_CLASS_CON, 17, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_32 },
  { &hf_sgp22_profileName   , BER_CLASS_CON, 18, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String_SIZE_0_64 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_listProfilesResponse_item(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_listProfilesResponse_item_sequence, hf_index, ett_sgp22_T_listProfilesResponse_item);

  return offset;
}


static const ber_sequence_t T_listProfilesResponse_sequence_of[1] = {
  { &hf_sgp22_listProfilesResponse_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_T_listProfilesResponse_item },
};

static int
dissect_sgp22_T_listProfilesResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_listProfilesResponse_sequence_of, hf_index, ett_sgp22_T_listProfilesResponse);

  return offset;
}


static const ber_sequence_t T_pollRpmPackageResponse_sequence[] = {
  { &hf_sgp22_rpmPackage    , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_RpmPackage },
  { &hf_sgp22_rpmPending    , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_NULL },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_pollRpmPackageResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_pollRpmPackageResponse_sequence, hf_index, ett_sgp22_T_pollRpmPackageResponse);

  return offset;
}


static const ber_sequence_t T_confirmDownloadResponse_sequence[] = {
  { &hf_sgp22_iccid         , BER_CLASS_APP, 26, BER_FLAGS_IMPLTAG, dissect_sgp22_Iccid },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_confirmDownloadResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_confirmDownloadResponse_sequence, hf_index, ett_sgp22_T_confirmDownloadResponse);

  return offset;
}


static const value_string sgp22_T_resultData_vals[] = {
  {   0, "startDownloadResponse" },
  {   3, "listProfilesResponse" },
  {   4, "pollRpmPackageResponse" },
  {   5, "confirmDownloadResponse" },
  { 0, NULL }
};

static const ber_choice_t T_resultData_choice[] = {
  {   0, &hf_sgp22_startDownloadResponse, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_T_startDownloadResponse },
  {   3, &hf_sgp22_listProfilesResponse, BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_T_listProfilesResponse },
  {   4, &hf_sgp22_pollRpmPackageResponse, BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_sgp22_T_pollRpmPackageResponse },
  {   5, &hf_sgp22_confirmDownloadResponse, BER_CLASS_CON, 5, BER_FLAGS_IMPLTAG, dissect_sgp22_T_confirmDownloadResponse },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_T_resultData(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_resultData_choice, hf_index, ett_sgp22_T_resultData,
                                 NULL);

  return offset;
}


static const ber_sequence_t E4EResponse_U_sequence[] = {
  { &hf_sgp22_resultCode    , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_E4EResultCode },
  { &hf_sgp22_resultData    , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_T_resultData },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_E4EResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   E4EResponse_U_sequence, hf_index, ett_sgp22_E4EResponse_U);

  return offset;
}



static int
dissect_sgp22_E4EResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_PRI, 4, true, dissect_sgp22_E4EResponse_U);

  return offset;
}


static const ber_sequence_t InitiateAuthenticationRequest_U_sequence[] = {
  { &hf_sgp22_euiccChallenge, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_Octet16 },
  { &hf_sgp22_smdpAddress   , BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_euiccInfo1    , BER_CLASS_CON, 32, BER_FLAGS_NOOWNTAG, dissect_sgp22_EUICCInfo1 },
  { &hf_sgp22_lpaRspCapability, BER_CLASS_CON, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_LpaRspCapability },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_InitiateAuthenticationRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   InitiateAuthenticationRequest_U_sequence, hf_index, ett_sgp22_InitiateAuthenticationRequest_U);

  return offset;
}



static int
dissect_sgp22_InitiateAuthenticationRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 57, true, dissect_sgp22_InitiateAuthenticationRequest_U);

  return offset;
}


static const ber_sequence_t AuthenticateClientRequest_U_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_authenticateServerResponse, BER_CLASS_CON, 56, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateServerResponse },
  { &hf_sgp22_deleteNotificationForDc, BER_CLASS_CON, 99, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_sgp22_DeleteNotificationForDc },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateClientRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateClientRequest_U_sequence, hf_index, ett_sgp22_AuthenticateClientRequest_U);

  return offset;
}



static int
dissect_sgp22_AuthenticateClientRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 59, true, dissect_sgp22_AuthenticateClientRequest_U);

  return offset;
}


static const ber_sequence_t GetBoundProfilePackageRequest_U_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_prepareDownloadResponse, BER_CLASS_CON, 33, BER_FLAGS_IMPLTAG, dissect_sgp22_PrepareDownloadResponse },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetBoundProfilePackageRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetBoundProfilePackageRequest_U_sequence, hf_index, ett_sgp22_GetBoundProfilePackageRequest_U);

  return offset;
}



static int
dissect_sgp22_GetBoundProfilePackageRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 58, true, dissect_sgp22_GetBoundProfilePackageRequest_U);

  return offset;
}


static const ber_sequence_t CancelSessionRequestEs9_U_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_cancelSessionResponse, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_CancelSessionResponse },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CancelSessionRequestEs9_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CancelSessionRequestEs9_U_sequence, hf_index, ett_sgp22_CancelSessionRequestEs9_U);

  return offset;
}



static int
dissect_sgp22_CancelSessionRequestEs9(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 65, true, dissect_sgp22_CancelSessionRequestEs9_U);

  return offset;
}


static const ber_sequence_t HandleNotification_U_sequence[] = {
  { &hf_sgp22_pendingNotification, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_sgp22_PendingNotification },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_HandleNotification_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   HandleNotification_U_sequence, hf_index, ett_sgp22_HandleNotification_U);

  return offset;
}



static int
dissect_sgp22_HandleNotification(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 61, true, dissect_sgp22_HandleNotification_U);

  return offset;
}


static const ber_sequence_t ConfirmDeviceChangeRequest_U_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_prepareDeviceChangeResponse, BER_CLASS_CON, 77, BER_FLAGS_NOOWNTAG, dissect_sgp22_PrepareDeviceChangeResponse },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ConfirmDeviceChangeRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ConfirmDeviceChangeRequest_U_sequence, hf_index, ett_sgp22_ConfirmDeviceChangeRequest_U);

  return offset;
}



static int
dissect_sgp22_ConfirmDeviceChangeRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 76, true, dissect_sgp22_ConfirmDeviceChangeRequest_U);

  return offset;
}


static const ber_sequence_t CheckEventRequest_U_sequence[] = {
  { &hf_sgp22_ecId          , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_16_32 },
  { &hf_sgp22_smdsAddress   , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CheckEventRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CheckEventRequest_U_sequence, hf_index, ett_sgp22_CheckEventRequest_U);

  return offset;
}



static int
dissect_sgp22_CheckEventRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 70, true, dissect_sgp22_CheckEventRequest_U);

  return offset;
}


static const ber_sequence_t CheckProgressRequest_U_sequence[] = {
  { &hf_sgp22_dcSessionId   , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING_SIZE_1_16 },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CheckProgressRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CheckProgressRequest_U_sequence, hf_index, ett_sgp22_CheckProgressRequest_U);

  return offset;
}



static int
dissect_sgp22_CheckProgressRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 97, true, dissect_sgp22_CheckProgressRequest_U);

  return offset;
}


static const value_string sgp22_RemoteProfileProvisioningRequest_U_vals[] = {
  {  57, "initiateAuthenticationRequest" },
  {  59, "authenticateClientRequest" },
  {  58, "getBoundProfilePackageRequest" },
  {  65, "cancelSessionRequestEs9" },
  {  61, "handleNotification" },
  {  76, "confirmDeviceChangeRequest" },
  {  70, "checkEventRequest" },
  {  97, "checkProgressRequest" },
  { 0, NULL }
};

static const ber_choice_t RemoteProfileProvisioningRequest_U_choice[] = {
  {  57, &hf_sgp22_initiateAuthenticationRequest, BER_CLASS_CON, 57, BER_FLAGS_IMPLTAG, dissect_sgp22_InitiateAuthenticationRequest },
  {  59, &hf_sgp22_authenticateClientRequest, BER_CLASS_CON, 59, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateClientRequest },
  {  58, &hf_sgp22_getBoundProfilePackageRequest, BER_CLASS_CON, 58, BER_FLAGS_IMPLTAG, dissect_sgp22_GetBoundProfilePackageRequest },
  {  65, &hf_sgp22_cancelSessionRequestEs9, BER_CLASS_CON, 65, BER_FLAGS_IMPLTAG, dissect_sgp22_CancelSessionRequestEs9 },
  {  61, &hf_sgp22_handleNotification, BER_CLASS_CON, 61, BER_FLAGS_IMPLTAG, dissect_sgp22_HandleNotification },
  {  76, &hf_sgp22_confirmDeviceChangeRequest, BER_CLASS_CON, 76, BER_FLAGS_IMPLTAG, dissect_sgp22_ConfirmDeviceChangeRequest },
  {  70, &hf_sgp22_checkEventRequest, BER_CLASS_CON, 70, BER_FLAGS_IMPLTAG, dissect_sgp22_CheckEventRequest },
  {  97, &hf_sgp22_checkProgressRequest, BER_CLASS_CON, 97, BER_FLAGS_IMPLTAG, dissect_sgp22_CheckProgressRequest },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_RemoteProfileProvisioningRequest_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  int choice;

  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 RemoteProfileProvisioningRequest_U_choice, hf_index, ett_sgp22_RemoteProfileProvisioningRequest_U,
                                 &choice);

  if (choice != -1) {
    col_append_str(actx->pinfo->cinfo, COL_INFO, val_to_str_const(RemoteProfileProvisioningRequest_U_choice[choice].value, sgp22_RemoteProfileProvisioningRequest_U_vals, "Unknown"));
  }

  return offset;
}



static int
dissect_sgp22_RemoteProfileProvisioningRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 2, true, dissect_sgp22_RemoteProfileProvisioningRequest_U);

  return offset;
}


static const ber_sequence_t InitiateAuthenticationOkEs9_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_serverSigned1 , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_ServerSigned1 },
  { &hf_sgp22_serverSignature1, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_euiccCiPKIdToBeUsed, BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_pkix1implicit_SubjectKeyIdentifier },
  { &hf_sgp22_serverCertificate, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_Certificate },
  { &hf_sgp22_otherCertsInChain, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_CertificateChain },
  { &hf_sgp22_crlList       , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_CertificateList },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_InitiateAuthenticationOkEs9(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   InitiateAuthenticationOkEs9_sequence, hf_index, ett_sgp22_InitiateAuthenticationOkEs9);

  return offset;
}


static const value_string sgp22_T_initiateAuthenticationError_vals[] = {
  {   1, "invalidDpAddress" },
  {   2, "euiccVersionNotSupportedByDp" },
  {   3, "ciPKIdNotSupported" },
  { 124, "invalidInputData" },
  { 125, "missingInputData" },
  { 126, "functionProviderBusy" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_initiateAuthenticationError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_InitiateAuthenticationResponse_U_vals[] = {
  {   0, "initiateAuthenticationOk" },
  {   1, "initiateAuthenticationError" },
  { 0, NULL }
};

static const ber_choice_t InitiateAuthenticationResponse_U_choice[] = {
  {   0, &hf_sgp22_initiateAuthenticationOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_InitiateAuthenticationOkEs9 },
  {   1, &hf_sgp22_initiateAuthenticationError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_initiateAuthenticationError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_InitiateAuthenticationResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 InitiateAuthenticationResponse_U_choice, hf_index, ett_sgp22_InitiateAuthenticationResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_InitiateAuthenticationResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 57, true, dissect_sgp22_InitiateAuthenticationResponse_U);

  return offset;
}


static const ber_sequence_t AuthenticateClientOk_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_profileMetadata, BER_CLASS_CON, 37, BER_FLAGS_IMPLTAG, dissect_sgp22_StoreMetadataRequest },
  { &hf_sgp22_smdpSigned2   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned2 },
  { &hf_sgp22_smdpSignature2, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_smdpCertificate, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_pkix1explicit_Certificate },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateClientOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateClientOk_sequence, hf_index, ett_sgp22_AuthenticateClientOk);

  return offset;
}


static const value_string sgp22_T_authenticateClientError_vals[] = {
  {   1, "eumCertificateInvalid" },
  {   2, "eumCertificateExpired" },
  {   3, "euiccCertificateInvalid" },
  {   4, "euiccCertificateExpired" },
  {   5, "euiccSignatureInvalid" },
  {   6, "matchingIdRefused" },
  {   7, "eidMismatch" },
  {   8, "noEligibleProfile" },
  {   9, "ciPKUnknown" },
  {  10, "invalidTransactionId" },
  {  11, "insufficientMemory" },
  {  12, "ciPKMismatch" },
  {  13, "euiccRspCapabilityHasChanged" },
  {  14, "lpaRspCapabilityHasChanged" },
  {  15, "deviceChangeNotSupported" },
  {  16, "deviceChangeNotAllowed" },
  {  17, "iccidUnkwon" },
  { 124, "invalidInputData" },
  { 125, "missingInputData" },
  { 126, "functionProviderBusy" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_authenticateClientError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t AuthenticateClientOkRpm_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_smdpSigned3   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned3 },
  { &hf_sgp22_smdpSignature3, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateClientOkRpm(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateClientOkRpm_sequence, hf_index, ett_sgp22_AuthenticateClientOkRpm);

  return offset;
}


static const ber_sequence_t AuthenticateClientOkDeviceChange_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_smdpSigned4   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned4 },
  { &hf_sgp22_smdpSignature4, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { &hf_sgp22_serviceProviderMessageForDc, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_LocalisedTextMessage },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateClientOkDeviceChange(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateClientOkDeviceChange_sequence, hf_index, ett_sgp22_AuthenticateClientOkDeviceChange);

  return offset;
}


static const ber_sequence_t AuthenticateClientOkDelayedDeviceChange_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_smdpSigned6   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned6 },
  { &hf_sgp22_smdpSignature6, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateClientOkDelayedDeviceChange(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateClientOkDelayedDeviceChange_sequence, hf_index, ett_sgp22_AuthenticateClientOkDelayedDeviceChange);

  return offset;
}


static const value_string sgp22_AuthenticateClientResponseEs9_U_vals[] = {
  {   0, "authenticateClientOk" },
  {   1, "authenticateClientError" },
  {   2, "authenticateClientOkRpm" },
  {   3, "authenticateClientOkDeviceChange" },
  {   4, "authenticateClientOkDelayedDeviceChange" },
  { 0, NULL }
};

static const ber_choice_t AuthenticateClientResponseEs9_U_choice[] = {
  {   0, &hf_sgp22_authenticateClientOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateClientOk },
  {   1, &hf_sgp22_authenticateClientError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_authenticateClientError },
  {   2, &hf_sgp22_authenticateClientOkRpm, BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateClientOkRpm },
  {   3, &hf_sgp22_authenticateClientOkDeviceChange, BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateClientOkDeviceChange },
  {   4, &hf_sgp22_authenticateClientOkDelayedDeviceChange, BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateClientOkDelayedDeviceChange },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateClientResponseEs9_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 AuthenticateClientResponseEs9_U_choice, hf_index, ett_sgp22_AuthenticateClientResponseEs9_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_AuthenticateClientResponseEs9(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 59, true, dissect_sgp22_AuthenticateClientResponseEs9_U);

  return offset;
}


static const ber_sequence_t GetBoundProfilePackageOk_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_boundProfilePackage, BER_CLASS_CON, 54, BER_FLAGS_IMPLTAG, dissect_sgp22_BoundProfilePackage },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetBoundProfilePackageOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   GetBoundProfilePackageOk_sequence, hf_index, ett_sgp22_GetBoundProfilePackageOk);

  return offset;
}


static const value_string sgp22_T_getBoundProfilePackageError_vals[] = {
  {   1, "euiccSignatureInvalid" },
  {   2, "confirmationCodeMissing" },
  {   3, "confirmationCodeRefused" },
  {   4, "confirmationCodeRetriesExceeded" },
  {   5, "bppRebindingRefused" },
  {   6, "downloadOrderExpired" },
  {  95, "invalidTransactionId" },
  { 124, "invalidInputData" },
  { 125, "missingInputData" },
  { 126, "functionProviderBusy" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_getBoundProfilePackageError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_GetBoundProfilePackageResponse_U_vals[] = {
  {   0, "getBoundProfilePackageOk" },
  {   1, "getBoundProfilePackageError" },
  { 0, NULL }
};

static const ber_choice_t GetBoundProfilePackageResponse_U_choice[] = {
  {   0, &hf_sgp22_getBoundProfilePackageOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_GetBoundProfilePackageOk },
  {   1, &hf_sgp22_getBoundProfilePackageError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_getBoundProfilePackageError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_GetBoundProfilePackageResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 GetBoundProfilePackageResponse_U_choice, hf_index, ett_sgp22_GetBoundProfilePackageResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_GetBoundProfilePackageResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 58, true, dissect_sgp22_GetBoundProfilePackageResponse_U);

  return offset;
}


static const ber_sequence_t CancelSessionOk_sequence[] = {
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CancelSessionOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CancelSessionOk_sequence, hf_index, ett_sgp22_CancelSessionOk);

  return offset;
}


static const value_string sgp22_T_cancelSessionError_vals[] = {
  {   1, "invalidTransactionId" },
  {   2, "euiccSignatureInvalid" },
  { 124, "invalidInputData" },
  { 125, "missingInputData" },
  { 126, "functionProviderBusy" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_cancelSessionError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_CancelSessionResponseEs9_U_vals[] = {
  {   0, "cancelSessionOk" },
  {   1, "cancelSessionError" },
  { 0, NULL }
};

static const ber_choice_t CancelSessionResponseEs9_U_choice[] = {
  {   0, &hf_sgp22_cancelSessionOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_CancelSessionOk },
  {   1, &hf_sgp22_cancelSessionError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_cancelSessionError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CancelSessionResponseEs9_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 CancelSessionResponseEs9_U_choice, hf_index, ett_sgp22_CancelSessionResponseEs9_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_CancelSessionResponseEs9(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 65, true, dissect_sgp22_CancelSessionResponseEs9_U);

  return offset;
}


static const ber_sequence_t EventRecord_sequence[] = {
  { &hf_sgp22_eventId       , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { &hf_sgp22_rspServerAddress, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_UTF8String },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_EventRecord(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EventRecord_sequence, hf_index, ett_sgp22_EventRecord);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_EventRecord_sequence_of[1] = {
  { &hf_sgp22_eventEntries_item_01, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_EventRecord },
};

static int
dissect_sgp22_SEQUENCE_OF_EventRecord(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_EventRecord_sequence_of, hf_index, ett_sgp22_SEQUENCE_OF_EventRecord);

  return offset;
}


static const ber_sequence_t AuthenticateClientOkEs11V2_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_eventEntries_01, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_SEQUENCE_OF_EventRecord },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateClientOkEs11V2(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateClientOkEs11V2_sequence, hf_index, ett_sgp22_AuthenticateClientOkEs11V2);

  return offset;
}


static const value_string sgp22_T_authenticateClientError_01_vals[] = {
  {   1, "eumCertificateInvalid" },
  {   2, "eumCertificateExpired" },
  {   3, "euiccCertificateInvalid" },
  {   4, "euiccCertificateExpired" },
  {   5, "euiccSignatureInvalid" },
  {   6, "eventIdUnknown" },
  {   7, "invalidTransactionId" },
  {   8, "ciPKUnknown" },
  {   9, "ciPKMismatch" },
  {  10, "euiccRspCapabilityHasChanged" },
  {  11, "lpaRspCapabilityHasChanged" },
  {  12, "pushServiceNotSupport" },
  {  13, "pushServiceRegistrationNotSupported" },
  { 124, "invalidInputData" },
  { 125, "missingInputData" },
  { 126, "functionProviderBusy" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_authenticateClientError_01(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t AuthenticateClientOkEs11V3_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_smdsSigned2   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdsSigned2 },
  { &hf_sgp22_smdsSignature2, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateClientOkEs11V3(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AuthenticateClientOkEs11V3_sequence, hf_index, ett_sgp22_AuthenticateClientOkEs11V3);

  return offset;
}


static const value_string sgp22_AuthenticateClientResponseEs11_U_vals[] = {
  {   0, "authenticateClientOk" },
  {   1, "authenticateClientError" },
  {   2, "authenticateClientOkV3" },
  { 0, NULL }
};

static const ber_choice_t AuthenticateClientResponseEs11_U_choice[] = {
  {   0, &hf_sgp22_authenticateClientOk_01, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateClientOkEs11V2 },
  {   1, &hf_sgp22_authenticateClientError_01, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_authenticateClientError_01 },
  {   2, &hf_sgp22_authenticateClientOkV3, BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateClientOkEs11V3 },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_AuthenticateClientResponseEs11_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 AuthenticateClientResponseEs11_U_choice, hf_index, ett_sgp22_AuthenticateClientResponseEs11_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_AuthenticateClientResponseEs11(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 64, true, dissect_sgp22_AuthenticateClientResponseEs11_U);

  return offset;
}


static const ber_sequence_t ConfirmDeviceChangeOk_sequence[] = {
  { &hf_sgp22_transactionId , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_TransactionId },
  { &hf_sgp22_smdpSigned5   , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_sgp22_SmdpSigned5 },
  { &hf_sgp22_smdpSignature5, BER_CLASS_APP, 55, BER_FLAGS_IMPLTAG, dissect_sgp22_OCTET_STRING },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ConfirmDeviceChangeOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ConfirmDeviceChangeOk_sequence, hf_index, ett_sgp22_ConfirmDeviceChangeOk);

  return offset;
}


static const value_string sgp22_T_confirmDeviceChangeError_vals[] = {
  {   1, "invalidTransactionId" },
  {   2, "euiccSignatureInvalid" },
  {   3, "confirmationCodeMissing" },
  {   4, "confirmationCodeRefused" },
  {   5, "confirmationCodeInvalidMatch" },
  {   6, "confirmationCodeRetriesExceeded" },
  { 124, "invalidInputData" },
  { 125, "missingInputData" },
  { 126, "functionProviderBusy" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_confirmDeviceChangeError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_ConfirmDeviceChangeResponse_U_vals[] = {
  {   0, "confirmDeviceChangeOk" },
  {   1, "confirmDeviceChangeError" },
  { 0, NULL }
};

static const ber_choice_t ConfirmDeviceChangeResponse_U_choice[] = {
  {   0, &hf_sgp22_confirmDeviceChangeOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_ConfirmDeviceChangeOk },
  {   1, &hf_sgp22_confirmDeviceChangeError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_confirmDeviceChangeError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_ConfirmDeviceChangeResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 ConfirmDeviceChangeResponse_U_choice, hf_index, ett_sgp22_ConfirmDeviceChangeResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_ConfirmDeviceChangeResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 76, true, dissect_sgp22_ConfirmDeviceChangeResponse_U);

  return offset;
}


static const ber_sequence_t CheckEventOk_sequence[] = {
  { &hf_sgp22_isPendingEvent, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_BOOLEAN },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CheckEventOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CheckEventOk_sequence, hf_index, ett_sgp22_CheckEventOk);

  return offset;
}


static const value_string sgp22_T_checkEventError_vals[] = {
  {   1, "invalidDsAddress" },
  {   2, "eventCheckingNotSupported" },
  {   3, "expiredEcid" },
  {   4, "unknownEcid" },
  { 124, "invalidInputData" },
  { 125, "missingInputData" },
  { 126, "functionProviderBusy" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_checkEventError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_CheckEventResponse_U_vals[] = {
  {   0, "checkEventOk" },
  {   1, "checkEventError" },
  { 0, NULL }
};

static const ber_choice_t CheckEventResponse_U_choice[] = {
  {   0, &hf_sgp22_checkEventOk  , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_CheckEventOk },
  {   1, &hf_sgp22_checkEventError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_checkEventError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CheckEventResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 CheckEventResponse_U_choice, hf_index, ett_sgp22_CheckEventResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_CheckEventResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 70, true, dissect_sgp22_CheckEventResponse_U);

  return offset;
}


static const ber_sequence_t CheckProgressOk_sequence[] = {
  { &hf_sgp22_retryDelay    , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_sgp22_INTEGER },
  { NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CheckProgressOk(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CheckProgressOk_sequence, hf_index, ett_sgp22_CheckProgressOk);

  return offset;
}


static const value_string sgp22_T_checkProgressError_vals[] = {
  {   4, "unknowndcSessionId" },
  { 124, "invalidInputData" },
  { 125, "missingInputData" },
  { 126, "functionProviderBusy" },
  { 127, "undefinedError" },
  { 0, NULL }
};


static int
dissect_sgp22_T_checkProgressError(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string sgp22_CheckProgressResponse_U_vals[] = {
  {   0, "checkProgressOk" },
  {   1, "checkProgressError" },
  { 0, NULL }
};

static const ber_choice_t CheckProgressResponse_U_choice[] = {
  {   0, &hf_sgp22_checkProgressOk, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_sgp22_CheckProgressOk },
  {   1, &hf_sgp22_checkProgressError, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_sgp22_T_checkProgressError },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_CheckProgressResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 CheckProgressResponse_U_choice, hf_index, ett_sgp22_CheckProgressResponse_U,
                                 NULL);

  return offset;
}



static int
dissect_sgp22_CheckProgressResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 97, true, dissect_sgp22_CheckProgressResponse_U);

  return offset;
}


static const value_string sgp22_RemoteProfileProvisioningResponse_U_vals[] = {
  {  57, "initiateAuthenticationResponse" },
  {  59, "authenticateClientResponseEs9" },
  {  58, "getBoundProfilePackageResponse" },
  {  65, "cancelSessionResponseEs9" },
  {  64, "authenticateClientResponseEs11" },
  {  76, "confirmDeviceChangeResponse" },
  {  70, "checkEventResponse" },
  {  97, "checkProgressResponse" },
  { 0, NULL }
};

static const ber_choice_t RemoteProfileProvisioningResponse_U_choice[] = {
  {  57, &hf_sgp22_initiateAuthenticationResponse, BER_CLASS_CON, 57, BER_FLAGS_IMPLTAG, dissect_sgp22_InitiateAuthenticationResponse },
  {  59, &hf_sgp22_authenticateClientResponseEs9, BER_CLASS_CON, 59, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateClientResponseEs9 },
  {  58, &hf_sgp22_getBoundProfilePackageResponse, BER_CLASS_CON, 58, BER_FLAGS_IMPLTAG, dissect_sgp22_GetBoundProfilePackageResponse },
  {  65, &hf_sgp22_cancelSessionResponseEs9, BER_CLASS_CON, 65, BER_FLAGS_IMPLTAG, dissect_sgp22_CancelSessionResponseEs9 },
  {  64, &hf_sgp22_authenticateClientResponseEs11, BER_CLASS_CON, 64, BER_FLAGS_IMPLTAG, dissect_sgp22_AuthenticateClientResponseEs11 },
  {  76, &hf_sgp22_confirmDeviceChangeResponse, BER_CLASS_CON, 76, BER_FLAGS_IMPLTAG, dissect_sgp22_ConfirmDeviceChangeResponse },
  {  70, &hf_sgp22_checkEventResponse, BER_CLASS_CON, 70, BER_FLAGS_IMPLTAG, dissect_sgp22_CheckEventResponse },
  {  97, &hf_sgp22_checkProgressResponse, BER_CLASS_CON, 97, BER_FLAGS_IMPLTAG, dissect_sgp22_CheckProgressResponse },
  { 0, NULL, 0, 0, 0, NULL }
};

static int
dissect_sgp22_RemoteProfileProvisioningResponse_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  int choice;

  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 RemoteProfileProvisioningResponse_U_choice, hf_index, ett_sgp22_RemoteProfileProvisioningResponse_U,
                                 &choice);

  if (choice != -1) {
    col_append_str(actx->pinfo->cinfo, COL_INFO, val_to_str_const(RemoteProfileProvisioningResponse_U_choice[choice].value, sgp22_RemoteProfileProvisioningResponse_U_vals, "Unknown"));
  }

  return offset;
}



static int
dissect_sgp22_RemoteProfileProvisioningResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, int offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_CON, 2, true, dissect_sgp22_RemoteProfileProvisioningResponse_U);

  return offset;
}

/*--- PDUs ---*/

static int dissect_PermittedEins_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_PermittedEins(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_PermittedEins_PDU);
  return offset;
}
static int dissect_BoundProfilePackage_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_BoundProfilePackage(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_BoundProfilePackage_PDU);
  return offset;
}
static int dissect_ProfileInstallationResult_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ProfileInstallationResult(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ProfileInstallationResult_PDU);
  return offset;
}
static int dissect_LoadRpmPackageResult_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_LoadRpmPackageResult(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_LoadRpmPackageResult_PDU);
  return offset;
}
static int dissect_EUICCInfo1_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_EUICCInfo1(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_EUICCInfo1_PDU);
  return offset;
}
static int dissect_EUICCInfo2_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_EUICCInfo2(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_EUICCInfo2_PDU);
  return offset;
}
static int dissect_UpdateMetadataRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_UpdateMetadataRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_UpdateMetadataRequest_PDU);
  return offset;
}
static int dissect_InitialiseSecureChannelRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_InitialiseSecureChannelRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_InitialiseSecureChannelRequest_PDU);
  return offset;
}
static int dissect_ConfigureISDPRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ConfigureISDPRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ConfigureISDPRequest_PDU);
  return offset;
}
static int dissect_StoreMetadataRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_StoreMetadataRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_StoreMetadataRequest_PDU);
  return offset;
}
static int dissect_ReplaceSessionKeysRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ReplaceSessionKeysRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ReplaceSessionKeysRequest_PDU);
  return offset;
}
static int dissect_ISDRProprietaryApplicationTemplate_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ISDRProprietaryApplicationTemplate(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ISDRProprietaryApplicationTemplate_PDU);
  return offset;
}
static int dissect_LpaeActivationRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_LpaeActivationRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_LpaeActivationRequest_PDU);
  return offset;
}
static int dissect_LpaeActivationResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_LpaeActivationResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_LpaeActivationResponse_PDU);
  return offset;
}
static int dissect_EuiccConfiguredDataRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_EuiccConfiguredDataRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_EuiccConfiguredDataRequest_PDU);
  return offset;
}
static int dissect_EuiccConfiguredDataResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_EuiccConfiguredDataResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_EuiccConfiguredDataResponse_PDU);
  return offset;
}
static int dissect_SetDefaultDpAddressRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_SetDefaultDpAddressRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_SetDefaultDpAddressRequest_PDU);
  return offset;
}
static int dissect_SetDefaultDpAddressResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_SetDefaultDpAddressResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_SetDefaultDpAddressResponse_PDU);
  return offset;
}
static int dissect_PrepareDownloadRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_PrepareDownloadRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_PrepareDownloadRequest_PDU);
  return offset;
}
static int dissect_PrepareDownloadResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_PrepareDownloadResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_PrepareDownloadResponse_PDU);
  return offset;
}
static int dissect_GetEuiccChallengeRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetEuiccChallengeRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetEuiccChallengeRequest_PDU);
  return offset;
}
static int dissect_GetEuiccChallengeResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetEuiccChallengeResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetEuiccChallengeResponse_PDU);
  return offset;
}
static int dissect_GetEuiccInfo1Request_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetEuiccInfo1Request(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetEuiccInfo1Request_PDU);
  return offset;
}
static int dissect_GetEuiccInfo2Request_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetEuiccInfo2Request(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetEuiccInfo2Request_PDU);
  return offset;
}
static int dissect_ListNotificationRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ListNotificationRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ListNotificationRequest_PDU);
  return offset;
}
static int dissect_ListNotificationResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ListNotificationResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ListNotificationResponse_PDU);
  return offset;
}
static int dissect_NotificationMetadata_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_NotificationMetadata(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_NotificationMetadata_PDU);
  return offset;
}
static int dissect_RetrieveNotificationsListRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_RetrieveNotificationsListRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_RetrieveNotificationsListRequest_PDU);
  return offset;
}
static int dissect_RetrieveNotificationsListResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_RetrieveNotificationsListResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_RetrieveNotificationsListResponse_PDU);
  return offset;
}
static int dissect_NotificationSentRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_NotificationSentRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_NotificationSentRequest_PDU);
  return offset;
}
static int dissect_NotificationSentResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_NotificationSentResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_NotificationSentResponse_PDU);
  return offset;
}
static int dissect_AuthenticateServerRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_AuthenticateServerRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_AuthenticateServerRequest_PDU);
  return offset;
}
static int dissect_AuthenticateServerResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_AuthenticateServerResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_AuthenticateServerResponse_PDU);
  return offset;
}
static int dissect_CancelSessionRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_CancelSessionRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_CancelSessionRequest_PDU);
  return offset;
}
static int dissect_CancelSessionResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_CancelSessionResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_CancelSessionResponse_PDU);
  return offset;
}
static int dissect_ProfileInfoListRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ProfileInfoListRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ProfileInfoListRequest_PDU);
  return offset;
}
static int dissect_ProfileInfoListResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ProfileInfoListResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ProfileInfoListResponse_PDU);
  return offset;
}
static int dissect_ProfileInfo_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ProfileInfo(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ProfileInfo_PDU);
  return offset;
}
static int dissect_EnableProfileRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_EnableProfileRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_EnableProfileRequest_PDU);
  return offset;
}
static int dissect_EnableProfileResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_EnableProfileResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_EnableProfileResponse_PDU);
  return offset;
}
static int dissect_DisableProfileRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_DisableProfileRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_DisableProfileRequest_PDU);
  return offset;
}
static int dissect_DisableProfileResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_DisableProfileResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_DisableProfileResponse_PDU);
  return offset;
}
static int dissect_DeleteProfileRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_DeleteProfileRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_DeleteProfileRequest_PDU);
  return offset;
}
static int dissect_DeleteProfileResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_DeleteProfileResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_DeleteProfileResponse_PDU);
  return offset;
}
static int dissect_EuiccMemoryResetRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_EuiccMemoryResetRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_EuiccMemoryResetRequest_PDU);
  return offset;
}
static int dissect_EuiccMemoryResetResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_EuiccMemoryResetResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_EuiccMemoryResetResponse_PDU);
  return offset;
}
static int dissect_GetEuiccDataRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetEuiccDataRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetEuiccDataRequest_PDU);
  return offset;
}
static int dissect_GetEuiccDataResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetEuiccDataResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetEuiccDataResponse_PDU);
  return offset;
}
static int dissect_SetNicknameRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_SetNicknameRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_SetNicknameRequest_PDU);
  return offset;
}
static int dissect_SetNicknameResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_SetNicknameResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_SetNicknameResponse_PDU);
  return offset;
}
static int dissect_GetRatRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetRatRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetRatRequest_PDU);
  return offset;
}
static int dissect_GetRatResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetRatResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetRatResponse_PDU);
  return offset;
}
static int dissect_AlertData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_AlertData(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_AlertData_PDU);
  return offset;
}
static int dissect_VerifySmdsResponseRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_VerifySmdsResponseRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_VerifySmdsResponseRequest_PDU);
  return offset;
}
static int dissect_VerifySmdsResponseResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_VerifySmdsResponseResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_VerifySmdsResponseResponse_PDU);
  return offset;
}
static int dissect_LoadRpmPackageRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_LoadRpmPackageRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_LoadRpmPackageRequest_PDU);
  return offset;
}
static int dissect_PrepareDeviceChangeRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_PrepareDeviceChangeRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_PrepareDeviceChangeRequest_PDU);
  return offset;
}
static int dissect_VerifyDeviceChangeRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_VerifyDeviceChangeRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_VerifyDeviceChangeRequest_PDU);
  return offset;
}
static int dissect_VerifyDeviceChangeResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_VerifyDeviceChangeResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_VerifyDeviceChangeResponse_PDU);
  return offset;
}
static int dissect_VerifySmdpResponseRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_VerifySmdpResponseRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_VerifySmdpResponseRequest_PDU);
  return offset;
}
static int dissect_VerifySmdpResponseResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_VerifySmdpResponseResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_VerifySmdpResponseResponse_PDU);
  return offset;
}
static int dissect_VerifyProfileRecoveryRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_VerifyProfileRecoveryRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_VerifyProfileRecoveryRequest_PDU);
  return offset;
}
static int dissect_VerifyProfileRecoveryResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_VerifyProfileRecoveryResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_VerifyProfileRecoveryResponse_PDU);
  return offset;
}
static int dissect_E4ERequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_E4ERequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_E4ERequest_PDU);
  return offset;
}
static int dissect_E4EResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_E4EResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_E4EResponse_PDU);
  return offset;
}
static int dissect_RemoteProfileProvisioningRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_RemoteProfileProvisioningRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_RemoteProfileProvisioningRequest_PDU);
  return offset;
}
static int dissect_RemoteProfileProvisioningResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_RemoteProfileProvisioningResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_RemoteProfileProvisioningResponse_PDU);
  return offset;
}
static int dissect_InitiateAuthenticationRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_InitiateAuthenticationRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_InitiateAuthenticationRequest_PDU);
  return offset;
}
static int dissect_InitiateAuthenticationResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_InitiateAuthenticationResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_InitiateAuthenticationResponse_PDU);
  return offset;
}
static int dissect_AuthenticateClientRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_AuthenticateClientRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_AuthenticateClientRequest_PDU);
  return offset;
}
static int dissect_AuthenticateClientResponseEs9_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_AuthenticateClientResponseEs9(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_AuthenticateClientResponseEs9_PDU);
  return offset;
}
static int dissect_GetBoundProfilePackageRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetBoundProfilePackageRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetBoundProfilePackageRequest_PDU);
  return offset;
}
static int dissect_GetBoundProfilePackageResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_GetBoundProfilePackageResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_GetBoundProfilePackageResponse_PDU);
  return offset;
}
static int dissect_HandleNotification_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_HandleNotification(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_HandleNotification_PDU);
  return offset;
}
static int dissect_AuthenticateClientResponseEs11_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_AuthenticateClientResponseEs11(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_AuthenticateClientResponseEs11_PDU);
  return offset;
}
static int dissect_CheckEventRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_CheckEventRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_CheckEventRequest_PDU);
  return offset;
}
static int dissect_CheckEventResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_CheckEventResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_CheckEventResponse_PDU);
  return offset;
}
static int dissect_ConfirmDeviceChangeRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ConfirmDeviceChangeRequest(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ConfirmDeviceChangeRequest_PDU);
  return offset;
}
static int dissect_ConfirmDeviceChangeResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  int offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_sgp22_ConfirmDeviceChangeResponse(false, tvb, offset, &asn1_ctx, tree, hf_sgp22_ConfirmDeviceChangeResponse_PDU);
  return offset;
}


static dissector_handle_t sgp22_handle;

static int dissect_sgp22(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  media_content_info_t *content_info = (media_content_info_t *)data;
  proto_item *sgp22_ti;
  proto_tree *sgp22_tree;
  int offset;

  if (!content_info ||
      ((content_info->type != MEDIA_CONTAINER_HTTP_REQUEST) &&
       (content_info->type != MEDIA_CONTAINER_HTTP_RESPONSE))) {
    return 0;
  }

  col_set_str(pinfo->cinfo, COL_PROTOCOL, "SGP.22");
  col_clear(pinfo->cinfo, COL_INFO);

  sgp22_ti = proto_tree_add_item(tree, proto_sgp22, tvb, 0, -1, ENC_NA);
  sgp22_tree = proto_item_add_subtree(sgp22_ti, ett_sgp22);

  if (content_info->type == MEDIA_CONTAINER_HTTP_REQUEST) {
    offset = dissect_RemoteProfileProvisioningRequest_PDU(tvb, pinfo, sgp22_tree, NULL);
  } else {
    offset = dissect_RemoteProfileProvisioningResponse_PDU(tvb, pinfo, sgp22_tree, NULL);
  }

  return offset;
}

void proto_register_sgp22(void)
{
  static hf_register_info hf[] = {
    { &hf_sgp22_PermittedEins_PDU,
      { "PermittedEins", "sgp22.PermittedEins",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_BoundProfilePackage_PDU,
      { "BoundProfilePackage", "sgp22.BoundProfilePackage_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ProfileInstallationResult_PDU,
      { "ProfileInstallationResult", "sgp22.ProfileInstallationResult_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_LoadRpmPackageResult_PDU,
      { "LoadRpmPackageResult", "sgp22.LoadRpmPackageResult",
        FT_UINT32, BASE_DEC, VALS(sgp22_LoadRpmPackageResult_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_EUICCInfo1_PDU,
      { "EUICCInfo1", "sgp22.EUICCInfo1_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_EUICCInfo2_PDU,
      { "EUICCInfo2", "sgp22.EUICCInfo2_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_UpdateMetadataRequest_PDU,
      { "UpdateMetadataRequest", "sgp22.UpdateMetadataRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_InitialiseSecureChannelRequest_PDU,
      { "InitialiseSecureChannelRequest", "sgp22.InitialiseSecureChannelRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ConfigureISDPRequest_PDU,
      { "ConfigureISDPRequest", "sgp22.ConfigureISDPRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_StoreMetadataRequest_PDU,
      { "StoreMetadataRequest", "sgp22.StoreMetadataRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ReplaceSessionKeysRequest_PDU,
      { "ReplaceSessionKeysRequest", "sgp22.ReplaceSessionKeysRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ISDRProprietaryApplicationTemplate_PDU,
      { "ISDRProprietaryApplicationTemplate", "sgp22.ISDRProprietaryApplicationTemplate_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_LpaeActivationRequest_PDU,
      { "LpaeActivationRequest", "sgp22.LpaeActivationRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_LpaeActivationResponse_PDU,
      { "LpaeActivationResponse", "sgp22.LpaeActivationResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_EuiccConfiguredDataRequest_PDU,
      { "EuiccConfiguredDataRequest", "sgp22.EuiccConfiguredDataRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_EuiccConfiguredDataResponse_PDU,
      { "EuiccConfiguredDataResponse", "sgp22.EuiccConfiguredDataResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_SetDefaultDpAddressRequest_PDU,
      { "SetDefaultDpAddressRequest", "sgp22.SetDefaultDpAddressRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_SetDefaultDpAddressResponse_PDU,
      { "SetDefaultDpAddressResponse", "sgp22.SetDefaultDpAddressResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_PrepareDownloadRequest_PDU,
      { "PrepareDownloadRequest", "sgp22.PrepareDownloadRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_PrepareDownloadResponse_PDU,
      { "PrepareDownloadResponse", "sgp22.PrepareDownloadResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_PrepareDownloadResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_GetEuiccChallengeRequest_PDU,
      { "GetEuiccChallengeRequest", "sgp22.GetEuiccChallengeRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_GetEuiccChallengeResponse_PDU,
      { "GetEuiccChallengeResponse", "sgp22.GetEuiccChallengeResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_GetEuiccInfo1Request_PDU,
      { "GetEuiccInfo1Request", "sgp22.GetEuiccInfo1Request_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_GetEuiccInfo2Request_PDU,
      { "GetEuiccInfo2Request", "sgp22.GetEuiccInfo2Request_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ListNotificationRequest_PDU,
      { "ListNotificationRequest", "sgp22.ListNotificationRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ListNotificationResponse_PDU,
      { "ListNotificationResponse", "sgp22.ListNotificationResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_ListNotificationResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_NotificationMetadata_PDU,
      { "NotificationMetadata", "sgp22.NotificationMetadata_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_RetrieveNotificationsListRequest_PDU,
      { "RetrieveNotificationsListRequest", "sgp22.RetrieveNotificationsListRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_RetrieveNotificationsListResponse_PDU,
      { "RetrieveNotificationsListResponse", "sgp22.RetrieveNotificationsListResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_RetrieveNotificationsListResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_NotificationSentRequest_PDU,
      { "NotificationSentRequest", "sgp22.NotificationSentRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_NotificationSentResponse_PDU,
      { "NotificationSentResponse", "sgp22.NotificationSentResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_AuthenticateServerRequest_PDU,
      { "AuthenticateServerRequest", "sgp22.AuthenticateServerRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_AuthenticateServerResponse_PDU,
      { "AuthenticateServerResponse", "sgp22.AuthenticateServerResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_AuthenticateServerResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_CancelSessionRequest_PDU,
      { "CancelSessionRequest", "sgp22.CancelSessionRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_CancelSessionResponse_PDU,
      { "CancelSessionResponse", "sgp22.CancelSessionResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_CancelSessionResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_ProfileInfoListRequest_PDU,
      { "ProfileInfoListRequest", "sgp22.ProfileInfoListRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ProfileInfoListResponse_PDU,
      { "ProfileInfoListResponse", "sgp22.ProfileInfoListResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_ProfileInfoListResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_ProfileInfo_PDU,
      { "ProfileInfo", "sgp22.ProfileInfo_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_EnableProfileRequest_PDU,
      { "EnableProfileRequest", "sgp22.EnableProfileRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_EnableProfileResponse_PDU,
      { "EnableProfileResponse", "sgp22.EnableProfileResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_DisableProfileRequest_PDU,
      { "DisableProfileRequest", "sgp22.DisableProfileRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_DisableProfileResponse_PDU,
      { "DisableProfileResponse", "sgp22.DisableProfileResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_DeleteProfileRequest_PDU,
      { "DeleteProfileRequest", "sgp22.DeleteProfileRequest",
        FT_UINT32, BASE_DEC, VALS(sgp22_DeleteProfileRequest_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_DeleteProfileResponse_PDU,
      { "DeleteProfileResponse", "sgp22.DeleteProfileResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_EuiccMemoryResetRequest_PDU,
      { "EuiccMemoryResetRequest", "sgp22.EuiccMemoryResetRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_EuiccMemoryResetResponse_PDU,
      { "EuiccMemoryResetResponse", "sgp22.EuiccMemoryResetResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_GetEuiccDataRequest_PDU,
      { "GetEuiccDataRequest", "sgp22.GetEuiccDataRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_GetEuiccDataResponse_PDU,
      { "GetEuiccDataResponse", "sgp22.GetEuiccDataResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_SetNicknameRequest_PDU,
      { "SetNicknameRequest", "sgp22.SetNicknameRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_SetNicknameResponse_PDU,
      { "SetNicknameResponse", "sgp22.SetNicknameResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_GetRatRequest_PDU,
      { "GetRatRequest", "sgp22.GetRatRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_GetRatResponse_PDU,
      { "GetRatResponse", "sgp22.GetRatResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_AlertData_PDU,
      { "AlertData", "sgp22.AlertData",
        FT_UINT32, BASE_DEC, VALS(sgp22_AlertData_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_VerifySmdsResponseRequest_PDU,
      { "VerifySmdsResponseRequest", "sgp22.VerifySmdsResponseRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_VerifySmdsResponseResponse_PDU,
      { "VerifySmdsResponseResponse", "sgp22.VerifySmdsResponseResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_VerifySmdsResponseResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_LoadRpmPackageRequest_PDU,
      { "LoadRpmPackageRequest", "sgp22.LoadRpmPackageRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_PrepareDeviceChangeRequest_PDU,
      { "PrepareDeviceChangeRequest", "sgp22.PrepareDeviceChangeRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_VerifyDeviceChangeRequest_PDU,
      { "VerifyDeviceChangeRequest", "sgp22.VerifyDeviceChangeRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_VerifyDeviceChangeResponse_PDU,
      { "VerifyDeviceChangeResponse", "sgp22.VerifyDeviceChangeResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_VerifyDeviceChangeResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_VerifySmdpResponseRequest_PDU,
      { "VerifySmdpResponseRequest", "sgp22.VerifySmdpResponseRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_VerifySmdpResponseResponse_PDU,
      { "VerifySmdpResponseResponse", "sgp22.VerifySmdpResponseResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_VerifySmdpResponseResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_VerifyProfileRecoveryRequest_PDU,
      { "VerifyProfileRecoveryRequest", "sgp22.VerifyProfileRecoveryRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_VerifyProfileRecoveryResponse_PDU,
      { "VerifyProfileRecoveryResponse", "sgp22.VerifyProfileRecoveryResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_VerifyProfileRecoveryResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_E4ERequest_PDU,
      { "E4ERequest", "sgp22.E4ERequest",
        FT_UINT32, BASE_DEC, VALS(sgp22_E4ERequest_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_E4EResponse_PDU,
      { "E4EResponse", "sgp22.E4EResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_RemoteProfileProvisioningRequest_PDU,
      { "RemoteProfileProvisioningRequest", "sgp22.RemoteProfileProvisioningRequest",
        FT_UINT32, BASE_DEC, VALS(sgp22_RemoteProfileProvisioningRequest_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_RemoteProfileProvisioningResponse_PDU,
      { "RemoteProfileProvisioningResponse", "sgp22.RemoteProfileProvisioningResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_RemoteProfileProvisioningResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_InitiateAuthenticationRequest_PDU,
      { "InitiateAuthenticationRequest", "sgp22.InitiateAuthenticationRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_InitiateAuthenticationResponse_PDU,
      { "InitiateAuthenticationResponse", "sgp22.InitiateAuthenticationResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_InitiateAuthenticationResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_AuthenticateClientRequest_PDU,
      { "AuthenticateClientRequest", "sgp22.AuthenticateClientRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_AuthenticateClientResponseEs9_PDU,
      { "AuthenticateClientResponseEs9", "sgp22.AuthenticateClientResponseEs9",
        FT_UINT32, BASE_DEC, VALS(sgp22_AuthenticateClientResponseEs9_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_GetBoundProfilePackageRequest_PDU,
      { "GetBoundProfilePackageRequest", "sgp22.GetBoundProfilePackageRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_GetBoundProfilePackageResponse_PDU,
      { "GetBoundProfilePackageResponse", "sgp22.GetBoundProfilePackageResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_GetBoundProfilePackageResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_HandleNotification_PDU,
      { "HandleNotification", "sgp22.HandleNotification_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_AuthenticateClientResponseEs11_PDU,
      { "AuthenticateClientResponseEs11", "sgp22.AuthenticateClientResponseEs11",
        FT_UINT32, BASE_DEC, VALS(sgp22_AuthenticateClientResponseEs11_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_CheckEventRequest_PDU,
      { "CheckEventRequest", "sgp22.CheckEventRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_CheckEventResponse_PDU,
      { "CheckEventResponse", "sgp22.CheckEventResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_CheckEventResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_ConfirmDeviceChangeRequest_PDU,
      { "ConfirmDeviceChangeRequest", "sgp22.ConfirmDeviceChangeRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ConfirmDeviceChangeResponse_PDU,
      { "ConfirmDeviceChangeResponse", "sgp22.ConfirmDeviceChangeResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_ConfirmDeviceChangeResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_PermittedEins_item,
      { "PermittedEins item", "sgp22.PermittedEins_item",
        FT_STRING, BASE_NONE, NULL, 0,
        "PrintableString", HFILL }},
    { &hf_sgp22_mccMnc,
      { "mccMnc", "sgp22.mccMnc",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING_SIZE_3", HFILL }},
    { &hf_sgp22_gid1,
      { "gid1", "sgp22.gid1",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_gid2,
      { "gid2", "sgp22.gid2",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_managingDpList,
      { "managingDpList", "sgp22.managingDpList",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_managingDpList_item,
      { "managingDpList item", "sgp22.managingDpList_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "T_managingDpList_item", HFILL }},
    { &hf_sgp22_managingDpOid,
      { "managingDpOid", "sgp22.managingDpOid",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_sgp22_rpmType,
      { "rpmType", "sgp22.rpmType",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_tagList,
      { "tagList", "sgp22.tagList",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_pollingAddress,
      { "pollingAddress", "sgp22.pollingAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_allowedCiPKId,
      { "allowedCiPKId", "sgp22.allowedCiPKId",
        FT_BYTES, BASE_NONE, NULL, 0,
        "SubjectKeyIdentifier", HFILL }},
    { &hf_sgp22_profileOwnerOid,
      { "profileOwnerOid", "sgp22.profileOwnerOid",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_sgp22_languageTag,
      { "languageTag", "sgp22.languageTag",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_message,
      { "message", "sgp22.message",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_pcmpAddress,
      { "pcmpAddress", "sgp22.pcmpAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_dpiEnable,
      { "dpiEnable", "sgp22.dpiEnable",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_triggerLprOnEnableProfile,
      { "triggerLprOnEnableProfile", "sgp22.triggerLprOnEnableProfile_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_CertificateChain_item,
      { "Certificate", "sgp22.Certificate_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_enterpriseOid,
      { "enterpriseOid", "sgp22.enterpriseOid",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_sgp22_enterpriseName,
      { "enterpriseName", "sgp22.enterpriseName",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_0_64", HFILL }},
    { &hf_sgp22_enterpriseRules,
      { "enterpriseRules", "sgp22.enterpriseRules_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_enterpriseRuleBits,
      { "enterpriseRuleBits", "sgp22.enterpriseRuleBits",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_numberOfNonEnterpriseProfiles,
      { "numberOfNonEnterpriseProfiles", "sgp22.numberOfNonEnterpriseProfiles",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_sgp22_VendorSpecificExtension_item,
      { "VendorSpecificExtension item", "sgp22.VendorSpecificExtension_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_vendorOid,
      { "vendorOid", "sgp22.vendorOid",
        FT_OID, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_vendorSpecificData,
      { "vendorSpecificData", "sgp22.vendorSpecificData_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_requestToDp,
      { "requestToDp", "sgp22.requestToDp_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpAddressForDc,
      { "smdpAddressForDc", "sgp22.smdpAddressForDc",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_eidRequired,
      { "eidRequired", "sgp22.eidRequired_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_tacRequired,
      { "tacRequired", "sgp22.tacRequired_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_usingStoredAc,
      { "usingStoredAc", "sgp22.usingStoredAc_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_activationCodeForDc,
      { "activationCodeForDc", "sgp22.activationCodeForDc",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_0_255", HFILL }},
    { &hf_sgp22_deleteOldProfile,
      { "deleteOldProfile", "sgp22.deleteOldProfile_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_initialiseSecureChannelRequest,
      { "initialiseSecureChannelRequest", "sgp22.initialiseSecureChannelRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_firstSequenceOf87,
      { "firstSequenceOf87", "sgp22.firstSequenceOf87",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_firstSequenceOf87_item,
      { "firstSequenceOf87 item", "sgp22.firstSequenceOf87_item",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_sequenceOf88,
      { "sequenceOf88", "sgp22.sequenceOf88",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_sequenceOf88_item,
      { "sequenceOf88 item", "sgp22.sequenceOf88_item",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_secondSequenceOf87,
      { "secondSequenceOf87", "sgp22.secondSequenceOf87",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_secondSequenceOf87_item,
      { "secondSequenceOf87 item", "sgp22.secondSequenceOf87_item",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_sequenceOf86,
      { "sequenceOf86", "sgp22.sequenceOf86",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_sequenceOf86_item,
      { "sequenceOf86 item", "sgp22.sequenceOf86_item",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_profileInstallationResultData,
      { "profileInstallationResultData", "sgp22.profileInstallationResultData_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccSignPIR,
      { "euiccSignPIR", "sgp22.euiccSignPIR",
        FT_BYTES, BASE_NONE, NULL, 0,
        "EuiccSign", HFILL }},
    { &hf_sgp22_transactionId,
      { "transactionId", "sgp22.transactionId",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_notificationMetadata,
      { "notificationMetadata", "sgp22.notificationMetadata_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpOid,
      { "smdpOid", "sgp22.smdpOid",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_sgp22_finalResult,
      { "finalResult", "sgp22.finalResult",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_finalResult_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_successResult,
      { "successResult", "sgp22.successResult_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_errorResult,
      { "errorResult", "sgp22.errorResult_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_aid,
      { "aid", "sgp22.aid",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING_SIZE_5_16", HFILL }},
    { &hf_sgp22_ppiResponse,
      { "ppiResponse", "sgp22.ppiResponse",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_bppCommandId,
      { "bppCommandId", "sgp22.bppCommandId",
        FT_INT32, BASE_DEC, VALS(sgp22_BppCommandId_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_errorReason,
      { "errorReason", "sgp22.errorReason",
        FT_INT32, BASE_DEC, VALS(sgp22_ErrorReason_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_RpmPackage_item,
      { "RpmCommand", "sgp22.RpmCommand_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_continueOnFailure,
      { "continueOnFailure", "sgp22.continueOnFailure_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_rpmCommandDetails,
      { "rpmCommandDetails", "sgp22.rpmCommandDetails",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_rpmCommandDetails_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_enable,
      { "enable", "sgp22.enable_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_iccid,
      { "iccid", "sgp22.iccid",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_disable,
      { "disable", "sgp22.disable_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_delete,
      { "delete", "sgp22.delete_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_listProfileInfo,
      { "listProfileInfo", "sgp22.listProfileInfo_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_updateMetadata,
      { "updateMetadata", "sgp22.updateMetadata_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_updateMetadataRequest,
      { "updateMetadataRequest", "sgp22.updateMetadataRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_contactPcmp,
      { "contactPcmp", "sgp22.contactPcmp_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_dpiRpm,
      { "dpiRpm", "sgp22.dpiRpm",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_loadRpmPackageResultSigned,
      { "loadRpmPackageResultSigned", "sgp22.loadRpmPackageResultSigned_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_loadRpmPackageResultNotSigned,
      { "loadRpmPackageResultNotSigned", "sgp22.loadRpmPackageResultNotSigned_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_loadRpmPackageResultDataSigned,
      { "loadRpmPackageResultDataSigned", "sgp22.loadRpmPackageResultDataSigned_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccSignRPR,
      { "euiccSignRPR", "sgp22.euiccSignRPR",
        FT_BYTES, BASE_NONE, NULL, 0,
        "EuiccSign", HFILL }},
    { &hf_sgp22_finalResult_01,
      { "finalResult", "sgp22.finalResult",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_finalResult_01_vals), 0,
        "T_finalResult_01", HFILL }},
    { &hf_sgp22_rpmPackageExecutionResult,
      { "rpmPackageExecutionResult", "sgp22.rpmPackageExecutionResult",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_RpmCommandResult", HFILL }},
    { &hf_sgp22_rpmPackageExecutionResult_item,
      { "RpmCommandResult", "sgp22.RpmCommandResult_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_loadRpmPackageErrorCodeSigned,
      { "loadRpmPackageErrorCodeSigned", "sgp22.loadRpmPackageErrorCodeSigned",
        FT_INT32, BASE_DEC, VALS(sgp22_LoadRpmPackageErrorCodeSigned_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_rpmCommandResultData,
      { "rpmCommandResultData", "sgp22.rpmCommandResultData",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_rpmCommandResultData_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_enableResult,
      { "enableResult", "sgp22.enableResult_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "EnableProfileResponse", HFILL }},
    { &hf_sgp22_disableResult,
      { "disableResult", "sgp22.disableResult_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "DisableProfileResponse", HFILL }},
    { &hf_sgp22_deleteResult,
      { "deleteResult", "sgp22.deleteResult_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "DeleteProfileResponse", HFILL }},
    { &hf_sgp22_listProfileInfoResult,
      { "listProfileInfoResult", "sgp22.listProfileInfoResult",
        FT_UINT32, BASE_DEC, VALS(sgp22_ProfileInfoListResponse_U_vals), 0,
        "ProfileInfoListResponse", HFILL }},
    { &hf_sgp22_updateMetadataResult,
      { "updateMetadataResult", "sgp22.updateMetadataResult",
        FT_INT32, BASE_DEC, VALS(sgp22_UpdateMetadataResponse_U_vals), 0,
        "UpdateMetadataResponse", HFILL }},
    { &hf_sgp22_contactPcmpResult,
      { "contactPcmpResult", "sgp22.contactPcmpResult",
        FT_UINT32, BASE_DEC, VALS(sgp22_ContactPcmpResponse_vals), 0,
        "ContactPcmpResponse", HFILL }},
    { &hf_sgp22_rpmProcessingTerminated,
      { "rpmProcessingTerminated", "sgp22.rpmProcessingTerminated",
        FT_INT32, BASE_DEC, VALS(sgp22_T_rpmProcessingTerminated_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_contactPcmpResponseOk,
      { "contactPcmpResponseOk", "sgp22.contactPcmpResponseOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_contactPcmpResponseError,
      { "contactPcmpResponseError", "sgp22.contactPcmpResponseError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_contactPcmpResponseError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_loadRpmPackageErrorCodeNotSigned,
      { "loadRpmPackageErrorCodeNotSigned", "sgp22.loadRpmPackageErrorCodeNotSigned",
        FT_INT32, BASE_DEC, VALS(sgp22_LoadRpmPackageErrorCodeNotSigned_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccNotificationSignature,
      { "euiccNotificationSignature", "sgp22.euiccNotificationSignature",
        FT_BYTES, BASE_NONE, NULL, 0,
        "EuiccSign", HFILL }},
    { &hf_sgp22_tac,
      { "tac", "sgp22.tac",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet4", HFILL }},
    { &hf_sgp22_deviceCapabilities,
      { "deviceCapabilities", "sgp22.deviceCapabilities_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_imei,
      { "imei", "sgp22.imei",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet8", HFILL }},
    { &hf_sgp22_preferredLanguages,
      { "preferredLanguages", "sgp22.preferredLanguages",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_preferredLanguages_item,
      { "preferredLanguages item", "sgp22.preferredLanguages_item",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_deviceTestMode,
      { "deviceTestMode", "sgp22.deviceTestMode_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_lpaRspCapability,
      { "lpaRspCapability", "sgp22.lpaRspCapability",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_gsmSupportedRelease,
      { "gsmSupportedRelease", "sgp22.gsmSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_utranSupportedRelease,
      { "utranSupportedRelease", "sgp22.utranSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_cdma2000onexSupportedRelease,
      { "cdma2000onexSupportedRelease", "sgp22.cdma2000onexSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_cdma2000hrpdSupportedRelease,
      { "cdma2000hrpdSupportedRelease", "sgp22.cdma2000hrpdSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_cdma2000ehrpdSupportedRelease,
      { "cdma2000ehrpdSupportedRelease", "sgp22.cdma2000ehrpdSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_eutranEpcSupportedRelease,
      { "eutranEpcSupportedRelease", "sgp22.eutranEpcSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_contactlessSupportedRelease,
      { "contactlessSupportedRelease", "sgp22.contactlessSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_rspCrlSupportedVersion,
      { "rspCrlSupportedVersion", "sgp22.rspCrlSupportedVersion",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_nrEpcSupportedRelease,
      { "nrEpcSupportedRelease", "sgp22.nrEpcSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_nr5gcSupportedRelease,
      { "nr5gcSupportedRelease", "sgp22.nr5gcSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_eutran5gcSupportedRelease,
      { "eutran5gcSupportedRelease", "sgp22.eutran5gcSupportedRelease",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_lpaSvn,
      { "lpaSvn", "sgp22.lpaSvn",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_catSupportedClasses,
      { "catSupportedClasses", "sgp22.catSupportedClasses",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccFormFactorType,
      { "euiccFormFactorType", "sgp22.euiccFormFactorType",
        FT_INT32, BASE_DEC, VALS(sgp22_EuiccFormFactorType_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_deviceAdditionalFeatureSupport,
      { "deviceAdditionalFeatureSupport", "sgp22.deviceAdditionalFeatureSupport_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_naiSupport,
      { "naiSupport", "sgp22.naiSupport",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_lowestSvn,
      { "lowestSvn", "sgp22.lowestSvn",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_euiccCiPKIdListForVerification,
      { "euiccCiPKIdListForVerification", "sgp22.euiccCiPKIdListForVerification",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_SubjectKeyIdentifier", HFILL }},
    { &hf_sgp22_euiccCiPKIdListForVerification_item,
      { "SubjectKeyIdentifier", "sgp22.SubjectKeyIdentifier",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccCiPKIdListForSigning,
      { "euiccCiPKIdListForSigning", "sgp22.euiccCiPKIdListForSigning",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_SubjectKeyIdentifier", HFILL }},
    { &hf_sgp22_euiccCiPKIdListForSigning_item,
      { "SubjectKeyIdentifier", "sgp22.SubjectKeyIdentifier",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccCiPKIdListForSigningV3,
      { "euiccCiPKIdListForSigningV3", "sgp22.euiccCiPKIdListForSigningV3",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_SubjectKeyIdentifier", HFILL }},
    { &hf_sgp22_euiccCiPKIdListForSigningV3_item,
      { "SubjectKeyIdentifier", "sgp22.SubjectKeyIdentifier",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccRspCapability,
      { "euiccRspCapability", "sgp22.euiccRspCapability",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_highestSvn,
      { "highestSvn", "sgp22.highestSvn",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_baseProfilePackageVersion,
      { "baseProfilePackageVersion", "sgp22.baseProfilePackageVersion",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_euiccFirmwareVersion,
      { "euiccFirmwareVersion", "sgp22.euiccFirmwareVersion",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_extCardResource,
      { "extCardResource", "sgp22.extCardResource",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_uiccCapability,
      { "uiccCapability", "sgp22.uiccCapability",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ts102241Version,
      { "ts102241Version", "sgp22.ts102241Version",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_globalplatformVersion,
      { "globalplatformVersion", "sgp22.globalplatformVersion",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_euiccCategory,
      { "euiccCategory", "sgp22.euiccCategory",
        FT_INT32, BASE_DEC, VALS(sgp22_T_euiccCategory_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_forbiddenProfilePolicyRules,
      { "forbiddenProfilePolicyRules", "sgp22.forbiddenProfilePolicyRules",
        FT_BYTES, BASE_NONE, NULL, 0,
        "PprIds", HFILL }},
    { &hf_sgp22_ppVersion,
      { "ppVersion", "sgp22.ppVersion",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_sasAcreditationNumber,
      { "sasAcreditationNumber", "sgp22.sasAcreditationNumber",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_0_64", HFILL }},
    { &hf_sgp22_certificationDataObject,
      { "certificationDataObject", "sgp22.certificationDataObject_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_treProperties,
      { "treProperties", "sgp22.treProperties",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_treProductReference,
      { "treProductReference", "sgp22.treProductReference",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_additionalProfilePackageVersions,
      { "additionalProfilePackageVersions", "sgp22.additionalProfilePackageVersions",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_VersionType", HFILL }},
    { &hf_sgp22_additionalProfilePackageVersions_item,
      { "VersionType", "sgp22.VersionType",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_lpaMode,
      { "lpaMode", "sgp22.lpaMode",
        FT_INT32, BASE_DEC, VALS(sgp22_LpaMode_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_additionalEuiccInfo,
      { "additionalEuiccInfo", "sgp22.additionalEuiccInfo",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING_SIZE_0_32", HFILL }},
    { &hf_sgp22_iotSpecificInfo,
      { "iotSpecificInfo", "sgp22.iotSpecificInfo_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_platformLabel,
      { "platformLabel", "sgp22.platformLabel",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_discoveryBaseURL,
      { "discoveryBaseURL", "sgp22.discoveryBaseURL",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_serviceProviderName,
      { "serviceProviderName", "sgp22.serviceProviderName",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_0_32", HFILL }},
    { &hf_sgp22_profileName,
      { "profileName", "sgp22.profileName",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_0_64", HFILL }},
    { &hf_sgp22_iconType,
      { "iconType", "sgp22.iconType",
        FT_INT32, BASE_DEC, VALS(sgp22_IconType_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_icon,
      { "icon", "sgp22.icon",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING_SIZE_0_1024", HFILL }},
    { &hf_sgp22_profilePolicyRules,
      { "profilePolicyRules", "sgp22.profilePolicyRules",
        FT_BYTES, BASE_NONE, NULL, 0,
        "PprIds", HFILL }},
    { &hf_sgp22_serviceSpecificDataStoredInEuicc,
      { "serviceSpecificDataStoredInEuicc", "sgp22.serviceSpecificDataStoredInEuicc",
        FT_UINT32, BASE_DEC, NULL, 0,
        "VendorSpecificExtension", HFILL }},
    { &hf_sgp22_notificationConfigurationInfo,
      { "notificationConfigurationInfo", "sgp22.notificationConfigurationInfo",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_NotificationConfigurationInformation", HFILL }},
    { &hf_sgp22_notificationConfigurationInfo_item,
      { "NotificationConfigurationInformation", "sgp22.NotificationConfigurationInformation_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_tagsForDeletion,
      { "tagsForDeletion", "sgp22.tagsForDeletion",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_rpmConfiguration,
      { "rpmConfiguration", "sgp22.rpmConfiguration_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_hriServerAddress,
      { "hriServerAddress", "sgp22.hriServerAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_lprConfiguration,
      { "lprConfiguration", "sgp22.lprConfiguration_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_enterpriseConfiguration,
      { "enterpriseConfiguration", "sgp22.enterpriseConfiguration_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_deviceChangeConfiguration,
      { "deviceChangeConfiguration", "sgp22.deviceChangeConfiguration",
        FT_UINT32, BASE_DEC, VALS(sgp22_DeviceChangeConfiguration_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_remoteOpId,
      { "remoteOpId", "sgp22.remoteOpId",
        FT_INT32, BASE_DEC, VALS(sgp22_RemoteOpId_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_controlRefTemplate,
      { "controlRefTemplate", "sgp22.controlRefTemplate_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpOtpk,
      { "smdpOtpk", "sgp22.smdpOtpk",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_smdpSign,
      { "smdpSign", "sgp22.smdpSign",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_keyType,
      { "keyType", "sgp22.keyType",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet1", HFILL }},
    { &hf_sgp22_keyLen,
      { "keyLen", "sgp22.keyLen",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet1", HFILL }},
    { &hf_sgp22_hostId,
      { "hostId", "sgp22.hostId",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OctetTo16", HFILL }},
    { &hf_sgp22_dpProprietaryData,
      { "dpProprietaryData", "sgp22.dpProprietaryData_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_dpOid,
      { "dpOid", "sgp22.dpOid",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_sgp22_profileClass,
      { "profileClass", "sgp22.profileClass",
        FT_INT32, BASE_DEC, VALS(sgp22_ProfileClass_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_profileOwner,
      { "profileOwner", "sgp22.profileOwner_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "OperatorId", HFILL }},
    { &hf_sgp22_serviceSpecificDataNotStoredInEuicc,
      { "serviceSpecificDataNotStoredInEuicc", "sgp22.serviceSpecificDataNotStoredInEuicc",
        FT_UINT32, BASE_DEC, NULL, 0,
        "VendorSpecificExtension", HFILL }},
    { &hf_sgp22_serviceProviderMessage,
      { "serviceProviderMessage", "sgp22.serviceProviderMessage_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "LocalisedTextMessage", HFILL }},
    { &hf_sgp22_serviceDescription,
      { "serviceDescription", "sgp22.serviceDescription",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_estimatedProfileSize,
      { "estimatedProfileSize", "sgp22.estimatedProfileSize",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_sgp22_profileManagementOperation,
      { "profileManagementOperation", "sgp22.profileManagementOperation",
        FT_BYTES, BASE_NONE, NULL, 0,
        "NotificationEvent", HFILL }},
    { &hf_sgp22_notificationAddress,
      { "notificationAddress", "sgp22.notificationAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_initialMacChainingValue,
      { "initialMacChainingValue", "sgp22.initialMacChainingValue",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_ppkEnc,
      { "ppkEnc", "sgp22.ppkEnc",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_ppkCmac,
      { "ppkCmac", "sgp22.ppkCmac",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_euiccConfiguration,
      { "euiccConfiguration", "sgp22.euiccConfiguration",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_lpaeOption,
      { "lpaeOption", "sgp22.lpaeOption",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_lpaeActivationResult,
      { "lpaeActivationResult", "sgp22.lpaeActivationResult",
        FT_INT32, BASE_DEC, VALS(sgp22_T_lpaeActivationResult_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_defaultDpAddress,
      { "defaultDpAddress", "sgp22.defaultDpAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_rootDsAddress,
      { "rootDsAddress", "sgp22.rootDsAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_additionalRootDsAddresses,
      { "additionalRootDsAddresses", "sgp22.additionalRootDsAddresses",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_additionalRootDsAddresses_item,
      { "additionalRootDsAddresses item", "sgp22.additionalRootDsAddresses_item",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_ciList,
      { "ciList", "sgp22.ciList",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ciList_item,
      { "ciList item", "sgp22.ciList_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "T_ciList_item", HFILL }},
    { &hf_sgp22_ciPKId,
      { "ciPKId", "sgp22.ciPKId",
        FT_BYTES, BASE_NONE, NULL, 0,
        "SubjectKeyIdentifier", HFILL }},
    { &hf_sgp22_ciName,
      { "ciName", "sgp22.ciName",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_setDefaultDpAddressResult,
      { "setDefaultDpAddressResult", "sgp22.setDefaultDpAddressResult",
        FT_INT32, BASE_DEC, VALS(sgp22_T_setDefaultDpAddressResult_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpSigned2,
      { "smdpSigned2", "sgp22.smdpSigned2_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpSignature2,
      { "smdpSignature2", "sgp22.smdpSignature2",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_hashCc,
      { "hashCc", "sgp22.hashCc",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet32", HFILL }},
    { &hf_sgp22_smdpCertificate,
      { "smdpCertificate", "sgp22.smdpCertificate_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "Certificate", HFILL }},
    { &hf_sgp22_ccRequiredFlag,
      { "ccRequiredFlag", "sgp22.ccRequiredFlag",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        "BOOLEAN", HFILL }},
    { &hf_sgp22_bppEuiccOtpk,
      { "bppEuiccOtpk", "sgp22.bppEuiccOtpk",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_rpmPending,
      { "rpmPending", "sgp22.rpmPending_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_downloadResponseOk,
      { "downloadResponseOk", "sgp22.downloadResponseOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "PrepareDownloadResponseOk", HFILL }},
    { &hf_sgp22_downloadResponseError,
      { "downloadResponseError", "sgp22.downloadResponseError_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "PrepareDownloadResponseError", HFILL }},
    { &hf_sgp22_euiccSigned2,
      { "euiccSigned2", "sgp22.euiccSigned2_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccSignature2,
      { "euiccSignature2", "sgp22.euiccSignature2",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_euiccOtpk,
      { "euiccOtpk", "sgp22.euiccOtpk",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_additionalInformation,
      { "additionalInformation", "sgp22.additionalInformation",
        FT_UINT32, BASE_DEC, NULL, 0,
        "VendorSpecificExtension", HFILL }},
    { &hf_sgp22_downloadErrorCode,
      { "downloadErrorCode", "sgp22.downloadErrorCode",
        FT_INT32, BASE_DEC, VALS(sgp22_DownloadErrorCode_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccChallenge,
      { "euiccChallenge", "sgp22.euiccChallenge",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet16", HFILL }},
    { &hf_sgp22_notificationMetadataList,
      { "notificationMetadataList", "sgp22.notificationMetadataList",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_NotificationMetadata", HFILL }},
    { &hf_sgp22_notificationMetadataList_item,
      { "NotificationMetadata", "sgp22.NotificationMetadata_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_listNotificationsResultError,
      { "listNotificationsResultError", "sgp22.listNotificationsResultError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_listNotificationsResultError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_seqNumber,
      { "seqNumber", "sgp22.seqNumber",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_sgp22_searchCriteria,
      { "searchCriteria", "sgp22.searchCriteria",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_searchCriteria_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_notificationList,
      { "notificationList", "sgp22.notificationList",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_PendingNotification", HFILL }},
    { &hf_sgp22_notificationList_item,
      { "PendingNotification", "sgp22.PendingNotification",
        FT_UINT32, BASE_DEC, VALS(sgp22_PendingNotification_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_notificationsListResultError,
      { "notificationsListResultError", "sgp22.notificationsListResultError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_notificationsListResultError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_profileInstallationResult,
      { "profileInstallationResult", "sgp22.profileInstallationResult_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_otherSignedNotification,
      { "otherSignedNotification", "sgp22.otherSignedNotification_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_tbsOtherNotification,
      { "tbsOtherNotification", "sgp22.tbsOtherNotification_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "NotificationMetadata", HFILL }},
    { &hf_sgp22_euiccCertificate,
      { "euiccCertificate", "sgp22.euiccCertificate_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "Certificate", HFILL }},
    { &hf_sgp22_nextCertInChain,
      { "nextCertInChain", "sgp22.nextCertInChain_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "Certificate", HFILL }},
    { &hf_sgp22_otherCertsInChain,
      { "otherCertsInChain", "sgp22.otherCertsInChain",
        FT_UINT32, BASE_DEC, NULL, 0,
        "CertificateChain", HFILL }},
    { &hf_sgp22_deleteNotificationStatus,
      { "deleteNotificationStatus", "sgp22.deleteNotificationStatus",
        FT_INT32, BASE_DEC, VALS(sgp22_T_deleteNotificationStatus_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_serverSigned1,
      { "serverSigned1", "sgp22.serverSigned1_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_serverSignature1,
      { "serverSignature1", "sgp22.serverSignature1",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_euiccCiPKIdToBeUsed,
      { "euiccCiPKIdToBeUsed", "sgp22.euiccCiPKIdToBeUsed",
        FT_BYTES, BASE_NONE, NULL, 0,
        "SubjectKeyIdentifier", HFILL }},
    { &hf_sgp22_serverCertificate,
      { "serverCertificate", "sgp22.serverCertificate_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "Certificate", HFILL }},
    { &hf_sgp22_ctxParams1,
      { "ctxParams1", "sgp22.ctxParams1",
        FT_UINT32, BASE_DEC, VALS(sgp22_CtxParams1_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_crlList,
      { "crlList", "sgp22.crlList",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_CertificateList", HFILL }},
    { &hf_sgp22_crlList_item,
      { "CertificateList", "sgp22.CertificateList_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_serverAddress,
      { "serverAddress", "sgp22.serverAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_serverChallenge,
      { "serverChallenge", "sgp22.serverChallenge",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet16", HFILL }},
    { &hf_sgp22_sessionContext,
      { "sessionContext", "sgp22.sessionContext_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_serverRspCapability,
      { "serverRspCapability", "sgp22.serverRspCapability",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ctxParamsForCommonAuthentication,
      { "ctxParamsForCommonAuthentication", "sgp22.ctxParamsForCommonAuthentication_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ctxParamsForDeviceChange,
      { "ctxParamsForDeviceChange", "sgp22.ctxParamsForDeviceChange_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ctxParamsForProfileRecovery,
      { "ctxParamsForProfileRecovery", "sgp22.ctxParamsForProfileRecovery_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ctxParamsForPushServiceRegistration,
      { "ctxParamsForPushServiceRegistration", "sgp22.ctxParamsForPushServiceRegistration_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_matchingId,
      { "matchingId", "sgp22.matchingId",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_deviceInfo,
      { "deviceInfo", "sgp22.deviceInfo_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_operationType,
      { "operationType", "sgp22.operationType",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_matchingIdSource,
      { "matchingIdSource", "sgp22.matchingIdSource",
        FT_UINT32, BASE_DEC, VALS(sgp22_MatchingIdSource_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_vendorSpecificExtension,
      { "vendorSpecificExtension", "sgp22.vendorSpecificExtension",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_targetEidValue,
      { "targetEidValue", "sgp22.targetEidValue",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet16", HFILL }},
    { &hf_sgp22_targetTacValue,
      { "targetTacValue", "sgp22.targetTacValue",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet4", HFILL }},
    { &hf_sgp22_selectedPushService,
      { "selectedPushService", "sgp22.selectedPushService",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_sgp22_pushToken,
      { "pushToken", "sgp22.pushToken",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_none,
      { "none", "sgp22.none_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_activationCode,
      { "activationCode", "sgp22.activationCode_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdsOid,
      { "smdsOid", "sgp22.smdsOid",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_sgp22_serverSvn,
      { "serverSvn", "sgp22.serverSvn",
        FT_STRING, BASE_NONE, NULL, 0,
        "VersionType", HFILL }},
    { &hf_sgp22_crlStaplingV3Used,
      { "crlStaplingV3Used", "sgp22.crlStaplingV3Used",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        "BOOLEAN", HFILL }},
    { &hf_sgp22_euiccCiPKIdToBeUsedV3,
      { "euiccCiPKIdToBeUsedV3", "sgp22.euiccCiPKIdToBeUsedV3",
        FT_BYTES, BASE_NONE, NULL, 0,
        "SubjectKeyIdentifier", HFILL }},
    { &hf_sgp22_supportedPushServices,
      { "supportedPushServices", "sgp22.supportedPushServices",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_supportedPushServices_item,
      { "supportedPushServices item", "sgp22.supportedPushServices_item",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_sgp22_authenticateResponseOk,
      { "authenticateResponseOk", "sgp22.authenticateResponseOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateResponseError,
      { "authenticateResponseError", "sgp22.authenticateResponseError_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccSigned1,
      { "euiccSigned1", "sgp22.euiccSigned1_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccSignature1,
      { "euiccSignature1", "sgp22.euiccSignature1",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_euiccInfo2,
      { "euiccInfo2", "sgp22.euiccInfo2_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateErrorCode,
      { "authenticateErrorCode", "sgp22.authenticateErrorCode",
        FT_INT32, BASE_DEC, VALS(sgp22_AuthenticateErrorCode_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_reason,
      { "reason", "sgp22.reason",
        FT_INT32, BASE_DEC, VALS(sgp22_CancelSessionReason_vals), 0,
        "CancelSessionReason", HFILL }},
    { &hf_sgp22_cancelSessionResponseOk,
      { "cancelSessionResponseOk", "sgp22.cancelSessionResponseOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_cancelSessionResponseError,
      { "cancelSessionResponseError", "sgp22.cancelSessionResponseError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_cancelSessionResponseError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccCancelSessionSigned,
      { "euiccCancelSessionSigned", "sgp22.euiccCancelSessionSigned_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccCancelSessionSignature,
      { "euiccCancelSessionSignature", "sgp22.euiccCancelSessionSignature",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_searchCriteria_01,
      { "searchCriteria", "sgp22.searchCriteria",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_searchCriteria_01_vals), 0,
        "T_searchCriteria_01", HFILL }},
    { &hf_sgp22_isdpAid,
      { "isdpAid", "sgp22.isdpAid",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OctetTo16", HFILL }},
    { &hf_sgp22_searchCriteria_02,
      { "searchCriteria", "sgp22.searchCriteria",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_searchCriteria_02_vals), 0,
        "T_searchCriteria_02", HFILL }},
    { &hf_sgp22_profileInfoListOk,
      { "profileInfoListOk", "sgp22.profileInfoListOk",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_ProfileInfo", HFILL }},
    { &hf_sgp22_profileInfoListOk_item,
      { "ProfileInfo", "sgp22.ProfileInfo_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_profileInfoListError,
      { "profileInfoListError", "sgp22.profileInfoListError",
        FT_INT32, BASE_DEC, VALS(sgp22_ProfileInfoListError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_profileState,
      { "profileState", "sgp22.profileState",
        FT_INT32, BASE_DEC, VALS(sgp22_ProfileState_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_profileNickname,
      { "profileNickname", "sgp22.profileNickname",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_0_64", HFILL }},
    { &hf_sgp22_enabledOnEsimPort,
      { "enabledOnEsimPort", "sgp22.enabledOnEsimPort",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_sgp22_profileSize,
      { "profileSize", "sgp22.profileSize",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_sgp22_profileIdentifier,
      { "profileIdentifier", "sgp22.profileIdentifier",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_profileIdentifier_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_refreshFlag,
      { "refreshFlag", "sgp22.refreshFlag",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        "BOOLEAN", HFILL }},
    { &hf_sgp22_targetEsimPort,
      { "targetEsimPort", "sgp22.targetEsimPort",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_sgp22_enableResult_01,
      { "enableResult", "sgp22.enableResult",
        FT_INT32, BASE_DEC, VALS(sgp22_T_enableResult_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_profileIdentifier_01,
      { "profileIdentifier", "sgp22.profileIdentifier",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_profileIdentifier_01_vals), 0,
        "T_profileIdentifier_01", HFILL }},
    { &hf_sgp22_disableResult_01,
      { "disableResult", "sgp22.disableResult",
        FT_INT32, BASE_DEC, VALS(sgp22_T_disableResult_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_deleteResult_01,
      { "deleteResult", "sgp22.deleteResult",
        FT_INT32, BASE_DEC, VALS(sgp22_T_deleteResult_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_resetOptions,
      { "resetOptions", "sgp22.resetOptions",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_resetResult,
      { "resetResult", "sgp22.resetResult",
        FT_INT32, BASE_DEC, VALS(sgp22_T_resetResult_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_tagList_01,
      { "tagList", "sgp22.tagList",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet1", HFILL }},
    { &hf_sgp22_eidValue,
      { "eidValue", "sgp22.eidValue",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Octet16", HFILL }},
    { &hf_sgp22_setNicknameResult,
      { "setNicknameResult", "sgp22.setNicknameResult",
        FT_INT32, BASE_DEC, VALS(sgp22_T_setNicknameResult_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_rat,
      { "rat", "sgp22.rat",
        FT_UINT32, BASE_DEC, NULL, 0,
        "RulesAuthorisationTable", HFILL }},
    { &hf_sgp22_RulesAuthorisationTable_item,
      { "ProfilePolicyAuthorisationRule", "sgp22.ProfilePolicyAuthorisationRule_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_pprIds,
      { "pprIds", "sgp22.pprIds",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_allowedOperators,
      { "allowedOperators", "sgp22.allowedOperators",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_OperatorId", HFILL }},
    { &hf_sgp22_allowedOperators_item,
      { "OperatorId", "sgp22.OperatorId_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_pprFlags,
      { "pprFlags", "sgp22.pprFlags",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_metadataUpdateEnabledProfile,
      { "metadataUpdateEnabledProfile", "sgp22.metadataUpdateEnabledProfile_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_pendingOperationAlert,
      { "pendingOperationAlert", "sgp22.pendingOperationAlert",
        FT_UINT32, BASE_DEC, VALS(sgp22_ServerWithPendingOperation_vals), 0,
        "ServerWithPendingOperation", HFILL }},
    { &hf_sgp22_pollingAddress_01,
      { "pollingAddress", "sgp22.pollingAddress_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_rootSmds,
      { "rootSmds", "sgp22.rootSmds_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_defaultSmdp,
      { "defaultSmdp", "sgp22.defaultSmdp_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_explicitAddress,
      { "explicitAddress", "sgp22.explicitAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_smdsSigned2,
      { "smdsSigned2", "sgp22.smdsSigned2_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdsSignature2,
      { "smdsSignature2", "sgp22.smdsSignature2",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_requestSpecificData,
      { "requestSpecificData", "sgp22.requestSpecificData",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_requestSpecificData_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_eventList,
      { "eventList", "sgp22.eventList_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_eventEntries,
      { "eventEntries", "sgp22.eventEntries",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_EventRecordV3", HFILL }},
    { &hf_sgp22_eventEntries_item,
      { "EventRecordV3", "sgp22.EventRecordV3_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ecId,
      { "ecId", "sgp22.ecId",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING_SIZE_16_32", HFILL }},
    { &hf_sgp22_pushServiceRefreshTime,
      { "pushServiceRefreshTime", "sgp22.pushServiceRefreshTime",
        FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0,
        "GeneralizedTime", HFILL }},
    { &hf_sgp22_pushServiceRegistrationResult,
      { "pushServiceRegistrationResult", "sgp22.pushServiceRegistrationResult_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_eventId,
      { "eventId", "sgp22.eventId",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_rspServerAddress,
      { "rspServerAddress", "sgp22.rspServerAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_eventType,
      { "eventType", "sgp22.eventType",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_sgp22_hashedIccids,
      { "hashedIccids", "sgp22.hashedIccids",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_hashedIccids_item,
      { "hashedIccids item", "sgp22.hashedIccids_item",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING_SIZE_32", HFILL }},
    { &hf_sgp22_salt,
      { "salt", "sgp22.salt",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING_SIZE_8_16", HFILL }},
    { &hf_sgp22_operatorId,
      { "operatorId", "sgp22.operatorId_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_verifySmdsResponseOk,
      { "verifySmdsResponseOk", "sgp22.verifySmdsResponseOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_verifySmdsResponseError,
      { "verifySmdsResponseError", "sgp22.verifySmdsResponseError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_verifySmdsResponseError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpSigned3,
      { "smdpSigned3", "sgp22.smdpSigned3_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpSignature3,
      { "smdpSignature3", "sgp22.smdpSignature3",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_rpmPackage,
      { "rpmPackage", "sgp22.rpmPackage",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpSigned4,
      { "smdpSigned4", "sgp22.smdpSigned4_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpSignature4,
      { "smdpSignature4", "sgp22.smdpSignature4",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_activationCodeForProfileRecovery,
      { "activationCodeForProfileRecovery", "sgp22.activationCodeForProfileRecovery",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_0_255", HFILL }},
    { &hf_sgp22_prepareDeviceChangeResponseOk,
      { "prepareDeviceChangeResponseOk", "sgp22.prepareDeviceChangeResponseOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_prepareDeviceChangeResponseError,
      { "prepareDeviceChangeResponseError", "sgp22.prepareDeviceChangeResponseError_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccSigned3,
      { "euiccSigned3", "sgp22.euiccSigned3_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccSignature3,
      { "euiccSignature3", "sgp22.euiccSignature3",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_eacEuiccOtpk,
      { "eacEuiccOtpk", "sgp22.eacEuiccOtpk",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_smdpSigned5,
      { "smdpSigned5", "sgp22.smdpSigned5_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpSignature5,
      { "smdpSignature5", "sgp22.smdpSignature5",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_deviceChangeResponse,
      { "deviceChangeResponse", "sgp22.deviceChangeResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_DeviceChangeResponse_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_deviceChangeData,
      { "deviceChangeData", "sgp22.deviceChangeData_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_encryptedDeviceChangeData,
      { "encryptedDeviceChangeData", "sgp22.encryptedDeviceChangeData_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_deleteNotificationForDcSupport,
      { "deleteNotificationForDcSupport", "sgp22.deleteNotificationForDcSupport_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_profileRecoverySupport,
      { "profileRecoverySupport", "sgp22.profileRecoverySupport_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_profileRecoveryValidityPeriod,
      { "profileRecoveryValidityPeriod", "sgp22.profileRecoveryValidityPeriod",
        FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0,
        "GeneralizedTime", HFILL }},
    { &hf_sgp22_eacSmdpOtpk,
      { "eacSmdpOtpk", "sgp22.eacSmdpOtpk",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_sequenceOf87,
      { "sequenceOf87", "sgp22.sequenceOf87",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_sequenceOf87_item,
      { "sequenceOf87 item", "sgp22.sequenceOf87_item",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_verifyDeviceChangeOk,
      { "verifyDeviceChangeOk", "sgp22.verifyDeviceChangeOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "DeviceChangeData", HFILL }},
    { &hf_sgp22_verifyDeviceChangeError,
      { "verifyDeviceChangeError", "sgp22.verifyDeviceChangeError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_verifyDeviceChangeError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpSigned6,
      { "smdpSigned6", "sgp22.smdpSigned6_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpSignature6,
      { "smdpSignature6", "sgp22.smdpSignature6",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_sgp22_requestSpecificData_01,
      { "requestSpecificData", "sgp22.requestSpecificData",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_requestSpecificData_01_vals), 0,
        "T_requestSpecificData_01", HFILL }},
    { &hf_sgp22_retryData,
      { "retryData", "sgp22.retryData_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_retryDelay,
      { "retryDelay", "sgp22.retryDelay",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_sgp22_dcSessionId,
      { "dcSessionId", "sgp22.dcSessionId",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING_SIZE_1_16", HFILL }},
    { &hf_sgp22_verifySmdpResponseOk,
      { "verifySmdpResponseOk", "sgp22.verifySmdpResponseOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_verifySmdpResponseError,
      { "verifySmdpResponseError", "sgp22.verifySmdpResponseError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_verifySmdpResponseError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_verifyProfileRecoveryOk,
      { "verifyProfileRecoveryOk", "sgp22.verifyProfileRecoveryOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_verifyProfileRecoveryError,
      { "verifyProfileRecoveryError", "sgp22.verifyProfileRecoveryError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_verifyProfileRecoveryError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_startDownload,
      { "startDownload", "sgp22.startDownload_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_activationCode_01,
      { "activationCode", "sgp22.activationCode",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_0_255", HFILL }},
    { &hf_sgp22_confirmDownload,
      { "confirmDownload", "sgp22.confirmDownload_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_enable_01,
      { "enable", "sgp22.enable_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_confirmationCode,
      { "confirmationCode", "sgp22.confirmationCode",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_pinCode,
      { "pinCode", "sgp22.pinCode",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_4_8", HFILL }},
    { &hf_sgp22_listProfiles,
      { "listProfiles", "sgp22.listProfiles_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_enableProfile,
      { "enableProfile", "sgp22.enableProfile_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_disableProfile,
      { "disableProfile", "sgp22.disableProfile_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_deleteProfile,
      { "deleteProfile", "sgp22.deleteProfile_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_euiccMemReset,
      { "euiccMemReset", "sgp22.euiccMemReset_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_changeConfirmationPin,
      { "changeConfirmationPin", "sgp22.changeConfirmationPin",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String_SIZE_9_17", HFILL }},
    { &hf_sgp22_setRpmAllow,
      { "setRpmAllow", "sgp22.setRpmAllow",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        "BOOLEAN", HFILL }},
    { &hf_sgp22_pollRpmPackage,
      { "pollRpmPackage", "sgp22.pollRpmPackage_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_confirmRpmPackage,
      { "confirmRpmPackage", "sgp22.confirmRpmPackage_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_cancelSession,
      { "cancelSession", "sgp22.cancelSession_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_resultCode,
      { "resultCode", "sgp22.resultCode",
        FT_INT32, BASE_DEC, VALS(sgp22_E4EResultCode_vals), 0,
        "E4EResultCode", HFILL }},
    { &hf_sgp22_resultData,
      { "resultData", "sgp22.resultData",
        FT_UINT32, BASE_DEC, VALS(sgp22_T_resultData_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_startDownloadResponse,
      { "startDownloadResponse", "sgp22.startDownloadResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_ccRequired,
      { "ccRequired", "sgp22.ccRequired_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_listProfilesResponse,
      { "listProfilesResponse", "sgp22.listProfilesResponse",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_listProfilesResponse_item,
      { "listProfilesResponse item", "sgp22.listProfilesResponse_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_pollRpmPackageResponse,
      { "pollRpmPackageResponse", "sgp22.pollRpmPackageResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_confirmDownloadResponse,
      { "confirmDownloadResponse", "sgp22.confirmDownloadResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_initiateAuthenticationRequest,
      { "initiateAuthenticationRequest", "sgp22.initiateAuthenticationRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateClientRequest,
      { "authenticateClientRequest", "sgp22.authenticateClientRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_getBoundProfilePackageRequest,
      { "getBoundProfilePackageRequest", "sgp22.getBoundProfilePackageRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_cancelSessionRequestEs9,
      { "cancelSessionRequestEs9", "sgp22.cancelSessionRequestEs9_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_handleNotification,
      { "handleNotification", "sgp22.handleNotification_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_confirmDeviceChangeRequest,
      { "confirmDeviceChangeRequest", "sgp22.confirmDeviceChangeRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_checkEventRequest,
      { "checkEventRequest", "sgp22.checkEventRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_checkProgressRequest,
      { "checkProgressRequest", "sgp22.checkProgressRequest_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_initiateAuthenticationResponse,
      { "initiateAuthenticationResponse", "sgp22.initiateAuthenticationResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_InitiateAuthenticationResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateClientResponseEs9,
      { "authenticateClientResponseEs9", "sgp22.authenticateClientResponseEs9",
        FT_UINT32, BASE_DEC, VALS(sgp22_AuthenticateClientResponseEs9_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_getBoundProfilePackageResponse,
      { "getBoundProfilePackageResponse", "sgp22.getBoundProfilePackageResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_GetBoundProfilePackageResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_cancelSessionResponseEs9,
      { "cancelSessionResponseEs9", "sgp22.cancelSessionResponseEs9",
        FT_UINT32, BASE_DEC, VALS(sgp22_CancelSessionResponseEs9_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateClientResponseEs11,
      { "authenticateClientResponseEs11", "sgp22.authenticateClientResponseEs11",
        FT_UINT32, BASE_DEC, VALS(sgp22_AuthenticateClientResponseEs11_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_confirmDeviceChangeResponse,
      { "confirmDeviceChangeResponse", "sgp22.confirmDeviceChangeResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_ConfirmDeviceChangeResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_checkEventResponse,
      { "checkEventResponse", "sgp22.checkEventResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_CheckEventResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_checkProgressResponse,
      { "checkProgressResponse", "sgp22.checkProgressResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_CheckProgressResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_smdpAddress,
      { "smdpAddress", "sgp22.smdpAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_euiccInfo1,
      { "euiccInfo1", "sgp22.euiccInfo1_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_initiateAuthenticationOk,
      { "initiateAuthenticationOk", "sgp22.initiateAuthenticationOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "InitiateAuthenticationOkEs9", HFILL }},
    { &hf_sgp22_initiateAuthenticationError,
      { "initiateAuthenticationError", "sgp22.initiateAuthenticationError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_initiateAuthenticationError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateServerResponse,
      { "authenticateServerResponse", "sgp22.authenticateServerResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_AuthenticateServerResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_deleteNotificationForDc,
      { "deleteNotificationForDc", "sgp22.deleteNotificationForDc_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateClientOk,
      { "authenticateClientOk", "sgp22.authenticateClientOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateClientError,
      { "authenticateClientError", "sgp22.authenticateClientError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_authenticateClientError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateClientOkRpm,
      { "authenticateClientOkRpm", "sgp22.authenticateClientOkRpm_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateClientOkDeviceChange,
      { "authenticateClientOkDeviceChange", "sgp22.authenticateClientOkDeviceChange_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateClientOkDelayedDeviceChange,
      { "authenticateClientOkDelayedDeviceChange", "sgp22.authenticateClientOkDelayedDeviceChange_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_profileMetadata,
      { "profileMetadata", "sgp22.profileMetadata_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "StoreMetadataRequest", HFILL }},
    { &hf_sgp22_serviceProviderMessageForDc,
      { "serviceProviderMessageForDc", "sgp22.serviceProviderMessageForDc_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "LocalisedTextMessage", HFILL }},
    { &hf_sgp22_prepareDownloadResponse,
      { "prepareDownloadResponse", "sgp22.prepareDownloadResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_PrepareDownloadResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_getBoundProfilePackageOk,
      { "getBoundProfilePackageOk", "sgp22.getBoundProfilePackageOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_getBoundProfilePackageError,
      { "getBoundProfilePackageError", "sgp22.getBoundProfilePackageError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_getBoundProfilePackageError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_boundProfilePackage,
      { "boundProfilePackage", "sgp22.boundProfilePackage_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_pendingNotification,
      { "pendingNotification", "sgp22.pendingNotification",
        FT_UINT32, BASE_DEC, VALS(sgp22_PendingNotification_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_cancelSessionResponse,
      { "cancelSessionResponse", "sgp22.cancelSessionResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_CancelSessionResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_cancelSessionOk,
      { "cancelSessionOk", "sgp22.cancelSessionOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_cancelSessionError,
      { "cancelSessionError", "sgp22.cancelSessionError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_cancelSessionError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_authenticateClientOk_01,
      { "authenticateClientOk", "sgp22.authenticateClientOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "AuthenticateClientOkEs11V2", HFILL }},
    { &hf_sgp22_authenticateClientError_01,
      { "authenticateClientError", "sgp22.authenticateClientError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_authenticateClientError_01_vals), 0,
        "T_authenticateClientError_01", HFILL }},
    { &hf_sgp22_authenticateClientOkV3,
      { "authenticateClientOkV3", "sgp22.authenticateClientOkV3_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "AuthenticateClientOkEs11V3", HFILL }},
    { &hf_sgp22_eventEntries_01,
      { "eventEntries", "sgp22.eventEntries",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_EventRecord", HFILL }},
    { &hf_sgp22_eventEntries_item_01,
      { "EventRecord", "sgp22.EventRecord_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_smdsAddress,
      { "smdsAddress", "sgp22.smdsAddress",
        FT_STRING, BASE_NONE, NULL, 0,
        "UTF8String", HFILL }},
    { &hf_sgp22_checkEventOk,
      { "checkEventOk", "sgp22.checkEventOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_checkEventError,
      { "checkEventError", "sgp22.checkEventError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_checkEventError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_isPendingEvent,
      { "isPendingEvent", "sgp22.isPendingEvent",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        "BOOLEAN", HFILL }},
    { &hf_sgp22_prepareDeviceChangeResponse,
      { "prepareDeviceChangeResponse", "sgp22.prepareDeviceChangeResponse",
        FT_UINT32, BASE_DEC, VALS(sgp22_PrepareDeviceChangeResponse_U_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_confirmDeviceChangeOk,
      { "confirmDeviceChangeOk", "sgp22.confirmDeviceChangeOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_confirmDeviceChangeError,
      { "confirmDeviceChangeError", "sgp22.confirmDeviceChangeError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_confirmDeviceChangeError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_checkProgressOk,
      { "checkProgressOk", "sgp22.checkProgressOk_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_checkProgressError,
      { "checkProgressError", "sgp22.checkProgressError",
        FT_INT32, BASE_DEC, VALS(sgp22_T_checkProgressError_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_contactlessSupport,
      { "contactlessSupport", "sgp22.UICCCapability.contactlessSupport",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_usimSupport,
      { "usimSupport", "sgp22.UICCCapability.usimSupport",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_isimSupport,
      { "isimSupport", "sgp22.UICCCapability.isimSupport",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_csimSupport,
      { "csimSupport", "sgp22.UICCCapability.csimSupport",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_akaMilenage,
      { "akaMilenage", "sgp22.UICCCapability.akaMilenage",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_akaCave,
      { "akaCave", "sgp22.UICCCapability.akaCave",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_akaTuak128,
      { "akaTuak128", "sgp22.UICCCapability.akaTuak128",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_akaTuak256,
      { "akaTuak256", "sgp22.UICCCapability.akaTuak256",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_usimTestAlgorithm,
      { "usimTestAlgorithm", "sgp22.UICCCapability.usimTestAlgorithm",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_rfu2,
      { "rfu2", "sgp22.UICCCapability.rfu2",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_gbaAuthenUsim,
      { "gbaAuthenUsim", "sgp22.UICCCapability.gbaAuthenUsim",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_gbaAuthenISim,
      { "gbaAuthenISim", "sgp22.UICCCapability.gbaAuthenISim",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_mbmsAuthenUsim,
      { "mbmsAuthenUsim", "sgp22.UICCCapability.mbmsAuthenUsim",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_eapClient,
      { "eapClient", "sgp22.UICCCapability.eapClient",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_javacard,
      { "javacard", "sgp22.UICCCapability.javacard",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_multos,
      { "multos", "sgp22.UICCCapability.multos",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_multipleUsimSupport,
      { "multipleUsimSupport", "sgp22.UICCCapability.multipleUsimSupport",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_multipleIsimSupport,
      { "multipleIsimSupport", "sgp22.UICCCapability.multipleIsimSupport",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_multipleCsimSupport,
      { "multipleCsimSupport", "sgp22.UICCCapability.multipleCsimSupport",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_berTlvFileSupport,
      { "berTlvFileSupport", "sgp22.UICCCapability.berTlvFileSupport",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_dfLinkSupport,
      { "dfLinkSupport", "sgp22.UICCCapability.dfLinkSupport",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_catTp,
      { "catTp", "sgp22.UICCCapability.catTp",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_getIdentity,
      { "getIdentity", "sgp22.UICCCapability.getIdentity",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_profile_a_x25519,
      { "profile-a-x25519", "sgp22.UICCCapability.profile.a.x25519",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_profile_b_p256,
      { "profile-b-p256", "sgp22.UICCCapability.profile.b.p256",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_suciCalculatorApi,
      { "suciCalculatorApi", "sgp22.UICCCapability.suciCalculatorApi",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_dns_resolution,
      { "dns-resolution", "sgp22.UICCCapability.dns.resolution",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_scp11ac,
      { "scp11ac", "sgp22.UICCCapability.scp11ac",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_scp11c_authorization_mechanism,
      { "scp11c-authorization-mechanism", "sgp22.UICCCapability.scp11c.authorization.mechanism",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_s16mode,
      { "s16mode", "sgp22.UICCCapability.s16mode",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_eaka,
      { "eaka", "sgp22.UICCCapability.eaka",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_UICCCapability_iotminimal,
      { "iotminimal", "sgp22.UICCCapability.iotminimal",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_PprIds_pprUpdateControl,
      { "pprUpdateControl", "sgp22.PprIds.pprUpdateControl",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_PprIds_ppr1,
      { "ppr1", "sgp22.PprIds.ppr1",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_PprIds_ppr2,
      { "ppr2", "sgp22.PprIds.ppr2",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_RpmType_enable,
      { "enable", "sgp22.RpmType.enable",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_RpmType_disable,
      { "disable", "sgp22.RpmType.disable",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_RpmType_delete,
      { "delete", "sgp22.RpmType.delete",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_RpmType_listProfileInfo,
      { "listProfileInfo", "sgp22.RpmType.listProfileInfo",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_RpmType_contactPcmp,
      { "contactPcmp", "sgp22.RpmType.contactPcmp",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_T_enterpriseRuleBits_referenceEnterpriseRule,
      { "referenceEnterpriseRule", "sgp22.T.enterpriseRuleBits.referenceEnterpriseRule",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_T_enterpriseRuleBits_priorityEnterpriseProfile,
      { "priorityEnterpriseProfile", "sgp22.T.enterpriseRuleBits.priorityEnterpriseProfile",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_T_enterpriseRuleBits_onlyEnterpriseProfilesCanBeInstalled,
      { "onlyEnterpriseProfilesCanBeInstalled", "sgp22.T.enterpriseRuleBits.onlyEnterpriseProfilesCanBeInstalled",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_a,
      { "a", "sgp22.CatSupportedClasses.a",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_b,
      { "b", "sgp22.CatSupportedClasses.b",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_c,
      { "c", "sgp22.CatSupportedClasses.c",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_d,
      { "d", "sgp22.CatSupportedClasses.d",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_e,
      { "e", "sgp22.CatSupportedClasses.e",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_f,
      { "f", "sgp22.CatSupportedClasses.f",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_g,
      { "g", "sgp22.CatSupportedClasses.g",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_h,
      { "h", "sgp22.CatSupportedClasses.h",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_i,
      { "i", "sgp22.CatSupportedClasses.i",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_j,
      { "j", "sgp22.CatSupportedClasses.j",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_k,
      { "k", "sgp22.CatSupportedClasses.k",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_l,
      { "l", "sgp22.CatSupportedClasses.l",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_m,
      { "m", "sgp22.CatSupportedClasses.m",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_n,
      { "n", "sgp22.CatSupportedClasses.n",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_o,
      { "o", "sgp22.CatSupportedClasses.o",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_p,
      { "p", "sgp22.CatSupportedClasses.p",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_q,
      { "q", "sgp22.CatSupportedClasses.q",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_r,
      { "r", "sgp22.CatSupportedClasses.r",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_s,
      { "s", "sgp22.CatSupportedClasses.s",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_t,
      { "t", "sgp22.CatSupportedClasses.t",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_u,
      { "u", "sgp22.CatSupportedClasses.u",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_v,
      { "v", "sgp22.CatSupportedClasses.v",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_w,
      { "w", "sgp22.CatSupportedClasses.w",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_x,
      { "x", "sgp22.CatSupportedClasses.x",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_y,
      { "y", "sgp22.CatSupportedClasses.y",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_z,
      { "z", "sgp22.CatSupportedClasses.z",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_aa,
      { "aa", "sgp22.CatSupportedClasses.aa",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_ab,
      { "ab", "sgp22.CatSupportedClasses.ab",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_ac,
      { "ac", "sgp22.CatSupportedClasses.ac",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_ad,
      { "ad", "sgp22.CatSupportedClasses.ad",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_ae,
      { "ae", "sgp22.CatSupportedClasses.ae",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_af,
      { "af", "sgp22.CatSupportedClasses.af",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_ag,
      { "ag", "sgp22.CatSupportedClasses.ag",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_ah,
      { "ah", "sgp22.CatSupportedClasses.ah",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_ai,
      { "ai", "sgp22.CatSupportedClasses.ai",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_aj,
      { "aj", "sgp22.CatSupportedClasses.aj",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_ak,
      { "ak", "sgp22.CatSupportedClasses.ak",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_al,
      { "al", "sgp22.CatSupportedClasses.al",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_CatSupportedClasses_am,
      { "am", "sgp22.CatSupportedClasses.am",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_crlStaplingV3Support,
      { "crlStaplingV3Support", "sgp22.LpaRspCapability.crlStaplingV3Support",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_certChainV3Support,
      { "certChainV3Support", "sgp22.LpaRspCapability.certChainV3Support",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_apduApiSupport,
      { "apduApiSupport", "sgp22.LpaRspCapability.apduApiSupport",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_enterpriseCapableDevice,
      { "enterpriseCapableDevice", "sgp22.LpaRspCapability.enterpriseCapableDevice",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_lpaProxySupport,
      { "lpaProxySupport", "sgp22.LpaRspCapability.lpaProxySupport",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_signedSmdsResponseV3Support,
      { "signedSmdsResponseV3Support", "sgp22.LpaRspCapability.signedSmdsResponseV3Support",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_euiccCiUpdateSupport,
      { "euiccCiUpdateSupport", "sgp22.LpaRspCapability.euiccCiUpdateSupport",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_eventCheckingSupport,
      { "eventCheckingSupport", "sgp22.LpaRspCapability.eventCheckingSupport",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_pushServiceSupport,
      { "pushServiceSupport", "sgp22.LpaRspCapability.pushServiceSupport",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_LpaRspCapability_pendingOperationAlertingSupport,
      { "pendingOperationAlertingSupport", "sgp22.LpaRspCapability.pendingOperationAlertingSupport",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_T_treProperties_isDiscrete,
      { "isDiscrete", "sgp22.T.treProperties.isDiscrete",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_T_treProperties_isIntegrated,
      { "isIntegrated", "sgp22.T.treProperties.isIntegrated",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_T_treProperties_usesRemoteMemory,
      { "usesRemoteMemory", "sgp22.T.treProperties.usesRemoteMemory",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_additionalProfile,
      { "additionalProfile", "sgp22.EuiccRspCapability.additionalProfile",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_loadCrlSupport,
      { "loadCrlSupport", "sgp22.EuiccRspCapability.loadCrlSupport",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_rpmSupport,
      { "rpmSupport", "sgp22.EuiccRspCapability.rpmSupport",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_testProfileSupport,
      { "testProfileSupport", "sgp22.EuiccRspCapability.testProfileSupport",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_deviceInfoExtensibilitySupport,
      { "deviceInfoExtensibilitySupport", "sgp22.EuiccRspCapability.deviceInfoExtensibilitySupport",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_serviceSpecificDataSupport,
      { "serviceSpecificDataSupport", "sgp22.EuiccRspCapability.serviceSpecificDataSupport",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_hriServerAddressSupport,
      { "hriServerAddressSupport", "sgp22.EuiccRspCapability.hriServerAddressSupport",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_serviceProviderMessageSupport,
      { "serviceProviderMessageSupport", "sgp22.EuiccRspCapability.serviceProviderMessageSupport",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_lpaProxySupport,
      { "lpaProxySupport", "sgp22.EuiccRspCapability.lpaProxySupport",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_enterpriseProfilesSupport,
      { "enterpriseProfilesSupport", "sgp22.EuiccRspCapability.enterpriseProfilesSupport",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_serviceDescriptionSupport,
      { "serviceDescriptionSupport", "sgp22.EuiccRspCapability.serviceDescriptionSupport",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_deviceChangeSupport,
      { "deviceChangeSupport", "sgp22.EuiccRspCapability.deviceChangeSupport",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_encryptedDeviceChangeDataSupport,
      { "encryptedDeviceChangeDataSupport", "sgp22.EuiccRspCapability.encryptedDeviceChangeDataSupport",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_estimatedProfileSizeIndicationSupport,
      { "estimatedProfileSizeIndicationSupport", "sgp22.EuiccRspCapability.estimatedProfileSizeIndicationSupport",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_profileSizeInProfilesInfoSupport,
      { "profileSizeInProfilesInfoSupport", "sgp22.EuiccRspCapability.profileSizeInProfilesInfoSupport",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_crlStaplingV3Support,
      { "crlStaplingV3Support", "sgp22.EuiccRspCapability.crlStaplingV3Support",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_certChainV3VerificationSupport,
      { "certChainV3VerificationSupport", "sgp22.EuiccRspCapability.certChainV3VerificationSupport",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_signedSmdsResponseV3Support,
      { "signedSmdsResponseV3Support", "sgp22.EuiccRspCapability.signedSmdsResponseV3Support",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_euiccRspCapInInfo1,
      { "euiccRspCapInInfo1", "sgp22.EuiccRspCapability.euiccRspCapInInfo1",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_osUpdateSupport,
      { "osUpdateSupport", "sgp22.EuiccRspCapability.osUpdateSupport",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_cancelForEmptySpnPnSupport,
      { "cancelForEmptySpnPnSupport", "sgp22.EuiccRspCapability.cancelForEmptySpnPnSupport",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_updateNotifConfigInfoSupport,
      { "updateNotifConfigInfoSupport", "sgp22.EuiccRspCapability.updateNotifConfigInfoSupport",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_updateMetadataV3Support,
      { "updateMetadataV3Support", "sgp22.EuiccRspCapability.updateMetadataV3Support",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_v3ObjectsInCtxParamsCASupport,
      { "v3ObjectsInCtxParamsCASupport", "sgp22.EuiccRspCapability.v3ObjectsInCtxParamsCASupport",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_EuiccRspCapability_pushServiceRegistrationSupport,
      { "pushServiceRegistrationSupport", "sgp22.EuiccRspCapability.pushServiceRegistrationSupport",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_NotificationEvent_notificationInstall,
      { "notificationInstall", "sgp22.NotificationEvent.notificationInstall",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_NotificationEvent_notificationLocalEnable,
      { "notificationLocalEnable", "sgp22.NotificationEvent.notificationLocalEnable",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_NotificationEvent_notificationLocalDisable,
      { "notificationLocalDisable", "sgp22.NotificationEvent.notificationLocalDisable",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_NotificationEvent_notificationLocalDelete,
      { "notificationLocalDelete", "sgp22.NotificationEvent.notificationLocalDelete",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_NotificationEvent_notificationRpmEnable,
      { "notificationRpmEnable", "sgp22.NotificationEvent.notificationRpmEnable",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_NotificationEvent_notificationRpmDisable,
      { "notificationRpmDisable", "sgp22.NotificationEvent.notificationRpmDisable",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_sgp22_NotificationEvent_notificationRpmDelete,
      { "notificationRpmDelete", "sgp22.NotificationEvent.notificationRpmDelete",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_sgp22_NotificationEvent_loadRpmPackageResult,
      { "loadRpmPackageResult", "sgp22.NotificationEvent.loadRpmPackageResult",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_sgp22_ServiceDescription_voice,
      { "voice", "sgp22.ServiceDescription.voice",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_ServiceDescription_data,
      { "data", "sgp22.ServiceDescription.data",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_T_euiccConfiguration_lpaeUsingCatSupported,
      { "lpaeUsingCatSupported", "sgp22.T.euiccConfiguration.lpaeUsingCatSupported",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_T_euiccConfiguration_lpaeUsingScwsSupported,
      { "lpaeUsingScwsSupported", "sgp22.T.euiccConfiguration.lpaeUsingScwsSupported",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_T_euiccConfiguration_enabledProfile,
      { "enabledProfile", "sgp22.T.euiccConfiguration.enabledProfile",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_T_euiccConfiguration_lpaeUsingE4Esupported,
      { "lpaeUsingE4Esupported", "sgp22.T.euiccConfiguration.lpaeUsingE4Esupported",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_T_lpaeOption_activateCatBasedLpae,
      { "activateCatBasedLpae", "sgp22.T.lpaeOption.activateCatBasedLpae",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_T_lpaeOption_activateScwsBasedLpae,
      { "activateScwsBasedLpae", "sgp22.T.lpaeOption.activateScwsBasedLpae",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_OperationType_profileDownload,
      { "profileDownload", "sgp22.OperationType.profileDownload",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_OperationType_rpm,
      { "rpm", "sgp22.OperationType.rpm",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_ServerRspCapability_crlStaplingV3Support,
      { "crlStaplingV3Support", "sgp22.ServerRspCapability.crlStaplingV3Support",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_ServerRspCapability_eventListSigningV3Support,
      { "eventListSigningV3Support", "sgp22.ServerRspCapability.eventListSigningV3Support",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_ServerRspCapability_pushServiceV3Support,
      { "pushServiceV3Support", "sgp22.ServerRspCapability.pushServiceV3Support",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_ServerRspCapability_cancelForEmptySpnPnSupport,
      { "cancelForEmptySpnPnSupport", "sgp22.ServerRspCapability.cancelForEmptySpnPnSupport",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_ServerRspCapability_cancelForSessionAbortedSupport,
      { "cancelForSessionAbortedSupport", "sgp22.ServerRspCapability.cancelForSessionAbortedSupport",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_T_resetOptions_deleteOperationalProfiles,
      { "deleteOperationalProfiles", "sgp22.T.resetOptions.deleteOperationalProfiles",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_sgp22_T_resetOptions_deleteFieldLoadedTestProfiles,
      { "deleteFieldLoadedTestProfiles", "sgp22.T.resetOptions.deleteFieldLoadedTestProfiles",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_sgp22_T_resetOptions_resetDefaultSmdpAddress,
      { "resetDefaultSmdpAddress", "sgp22.T.resetOptions.resetDefaultSmdpAddress",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_sgp22_T_resetOptions_deletePreLoadedTestProfiles,
      { "deletePreLoadedTestProfiles", "sgp22.T.resetOptions.deletePreLoadedTestProfiles",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_sgp22_T_resetOptions_deleteProvisioningProfiles,
      { "deleteProvisioningProfiles", "sgp22.T.resetOptions.deleteProvisioningProfiles",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_sgp22_T_pprFlags_consentRequired,
      { "consentRequired", "sgp22.T.pprFlags.consentRequired",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
  };

  static int *ett[] = {
    &ett_sgp22,
    &ett_sgp22_UICCCapability,
    &ett_sgp22_PermittedEins,
    &ett_sgp22_PprIds,
    &ett_sgp22_OperatorId,
    &ett_sgp22_RpmConfiguration,
    &ett_sgp22_T_managingDpList,
    &ett_sgp22_T_managingDpList_item,
    &ett_sgp22_RpmType,
    &ett_sgp22_LocalisedTextMessage,
    &ett_sgp22_LprConfiguration,
    &ett_sgp22_CertificateChain,
    &ett_sgp22_EnterpriseConfiguration,
    &ett_sgp22_T_enterpriseRules,
    &ett_sgp22_T_enterpriseRuleBits,
    &ett_sgp22_VendorSpecificExtension,
    &ett_sgp22_VendorSpecificExtension_item,
    &ett_sgp22_DeviceChangeConfiguration,
    &ett_sgp22_T_requestToDp,
    &ett_sgp22_T_usingStoredAc,
    &ett_sgp22_BoundProfilePackage_U,
    &ett_sgp22_T_firstSequenceOf87,
    &ett_sgp22_T_sequenceOf88,
    &ett_sgp22_T_secondSequenceOf87,
    &ett_sgp22_T_sequenceOf86,
    &ett_sgp22_ProfileInstallationResult_U,
    &ett_sgp22_ProfileInstallationResultData_U,
    &ett_sgp22_T_finalResult,
    &ett_sgp22_SuccessResult,
    &ett_sgp22_ErrorResult,
    &ett_sgp22_RpmPackage,
    &ett_sgp22_RpmCommand,
    &ett_sgp22_T_rpmCommandDetails,
    &ett_sgp22_T_enable,
    &ett_sgp22_T_disable,
    &ett_sgp22_T_delete,
    &ett_sgp22_T_updateMetadata,
    &ett_sgp22_T_contactPcmp,
    &ett_sgp22_LoadRpmPackageResult_U,
    &ett_sgp22_LoadRpmPackageResultSigned,
    &ett_sgp22_LoadRpmPackageResultDataSigned,
    &ett_sgp22_T_finalResult_01,
    &ett_sgp22_SEQUENCE_OF_RpmCommandResult,
    &ett_sgp22_RpmCommandResult,
    &ett_sgp22_T_rpmCommandResultData,
    &ett_sgp22_ContactPcmpResponse,
    &ett_sgp22_T_contactPcmpResponseOk,
    &ett_sgp22_LoadRpmPackageResultNotSigned,
    &ett_sgp22_DeleteNotificationForDc_U,
    &ett_sgp22_DeviceInfo,
    &ett_sgp22_T_preferredLanguages,
    &ett_sgp22_DeviceCapabilities,
    &ett_sgp22_CatSupportedClasses,
    &ett_sgp22_DeviceAdditionalFeatureSupport,
    &ett_sgp22_LpaRspCapability,
    &ett_sgp22_EUICCInfo1_U,
    &ett_sgp22_SEQUENCE_OF_SubjectKeyIdentifier,
    &ett_sgp22_EUICCInfo2_U,
    &ett_sgp22_T_treProperties,
    &ett_sgp22_SEQUENCE_OF_VersionType,
    &ett_sgp22_EuiccRspCapability,
    &ett_sgp22_CertificationDataObject,
    &ett_sgp22_IoTSpecificInfo,
    &ett_sgp22_UpdateMetadataRequest_U,
    &ett_sgp22_SEQUENCE_OF_NotificationConfigurationInformation,
    &ett_sgp22_InitialiseSecureChannelRequest_U,
    &ett_sgp22_ControlRefTemplate,
    &ett_sgp22_ConfigureISDPRequest_U,
    &ett_sgp22_DpProprietaryData,
    &ett_sgp22_StoreMetadataRequest_U,
    &ett_sgp22_NotificationEvent,
    &ett_sgp22_NotificationConfigurationInformation,
    &ett_sgp22_ServiceDescription,
    &ett_sgp22_ReplaceSessionKeysRequest_U,
    &ett_sgp22_ISDRProprietaryApplicationTemplate_U,
    &ett_sgp22_T_euiccConfiguration,
    &ett_sgp22_LpaeActivationRequest_U,
    &ett_sgp22_T_lpaeOption,
    &ett_sgp22_LpaeActivationResponse_U,
    &ett_sgp22_EuiccConfiguredDataRequest_U,
    &ett_sgp22_EuiccConfiguredDataResponse_U,
    &ett_sgp22_T_additionalRootDsAddresses,
    &ett_sgp22_T_ciList,
    &ett_sgp22_T_ciList_item,
    &ett_sgp22_SetDefaultDpAddressRequest_U,
    &ett_sgp22_SetDefaultDpAddressResponse_U,
    &ett_sgp22_PrepareDownloadRequest_U,
    &ett_sgp22_SmdpSigned2,
    &ett_sgp22_PrepareDownloadResponse_U,
    &ett_sgp22_PrepareDownloadResponseOk,
    &ett_sgp22_EUICCSigned2,
    &ett_sgp22_PrepareDownloadResponseError,
    &ett_sgp22_GetEuiccChallengeRequest_U,
    &ett_sgp22_GetEuiccChallengeResponse_U,
    &ett_sgp22_GetEuiccInfo1Request_U,
    &ett_sgp22_GetEuiccInfo2Request_U,
    &ett_sgp22_ListNotificationRequest_U,
    &ett_sgp22_ListNotificationResponse_U,
    &ett_sgp22_SEQUENCE_OF_NotificationMetadata,
    &ett_sgp22_NotificationMetadata_U,
    &ett_sgp22_RetrieveNotificationsListRequest_U,
    &ett_sgp22_T_searchCriteria,
    &ett_sgp22_RetrieveNotificationsListResponse_U,
    &ett_sgp22_SEQUENCE_OF_PendingNotification,
    &ett_sgp22_PendingNotification,
    &ett_sgp22_OtherSignedNotification,
    &ett_sgp22_NotificationSentRequest_U,
    &ett_sgp22_NotificationSentResponse_U,
    &ett_sgp22_AuthenticateServerRequest_U,
    &ett_sgp22_SEQUENCE_OF_CertificateList,
    &ett_sgp22_ServerSigned1,
    &ett_sgp22_CtxParams1,
    &ett_sgp22_CtxParamsForCommonAuthentication,
    &ett_sgp22_CtxParamsForDeviceChange,
    &ett_sgp22_CtxParamsForProfileRecovery,
    &ett_sgp22_CtxParamsForPushServiceRegistration,
    &ett_sgp22_MatchingIdSource,
    &ett_sgp22_OperationType,
    &ett_sgp22_SessionContext,
    &ett_sgp22_T_supportedPushServices,
    &ett_sgp22_ServerRspCapability,
    &ett_sgp22_AuthenticateServerResponse_U,
    &ett_sgp22_AuthenticateResponseOk,
    &ett_sgp22_EuiccSigned1,
    &ett_sgp22_AuthenticateResponseError,
    &ett_sgp22_CancelSessionRequest_U,
    &ett_sgp22_CancelSessionResponse_U,
    &ett_sgp22_CancelSessionResponseOk,
    &ett_sgp22_EuiccCancelSessionSigned,
    &ett_sgp22_ProfileInfoListRequest_U,
    &ett_sgp22_T_searchCriteria_01,
    &ett_sgp22_ListProfileInfo_U,
    &ett_sgp22_T_searchCriteria_02,
    &ett_sgp22_ProfileInfoListResponse_U,
    &ett_sgp22_SEQUENCE_OF_ProfileInfo,
    &ett_sgp22_ProfileInfo_U,
    &ett_sgp22_EnableProfileRequest_U,
    &ett_sgp22_T_profileIdentifier,
    &ett_sgp22_EnableProfileResponse_U,
    &ett_sgp22_DisableProfileRequest_U,
    &ett_sgp22_T_profileIdentifier_01,
    &ett_sgp22_DisableProfileResponse_U,
    &ett_sgp22_DeleteProfileRequest_U,
    &ett_sgp22_DeleteProfileResponse_U,
    &ett_sgp22_EuiccMemoryResetRequest_U,
    &ett_sgp22_T_resetOptions,
    &ett_sgp22_EuiccMemoryResetResponse_U,
    &ett_sgp22_GetEuiccDataRequest_U,
    &ett_sgp22_GetEuiccDataResponse_U,
    &ett_sgp22_SetNicknameRequest_U,
    &ett_sgp22_SetNicknameResponse_U,
    &ett_sgp22_GetRatRequest_U,
    &ett_sgp22_GetRatResponse_U,
    &ett_sgp22_RulesAuthorisationTable,
    &ett_sgp22_ProfilePolicyAuthorisationRule,
    &ett_sgp22_SEQUENCE_OF_OperatorId,
    &ett_sgp22_T_pprFlags,
    &ett_sgp22_AlertData_U,
    &ett_sgp22_MetadataUpdateEnabledProfile,
    &ett_sgp22_ServerWithPendingOperation,
    &ett_sgp22_VerifySmdsResponseRequest_U,
    &ett_sgp22_SmdsSigned2,
    &ett_sgp22_T_requestSpecificData,
    &ett_sgp22_T_eventList,
    &ett_sgp22_SEQUENCE_OF_EventRecordV3,
    &ett_sgp22_T_pushServiceRegistrationResult,
    &ett_sgp22_EventRecordV3,
    &ett_sgp22_T_hashedIccids,
    &ett_sgp22_VerifySmdsResponseResponse_U,
    &ett_sgp22_LoadRpmPackageRequest_U,
    &ett_sgp22_SmdpSigned3,
    &ett_sgp22_PrepareDeviceChangeRequest_U,
    &ett_sgp22_SmdpSigned4,
    &ett_sgp22_PrepareDeviceChangeResponse_U,
    &ett_sgp22_PrepareDeviceChangeResponseOk,
    &ett_sgp22_EUICCSigned3,
    &ett_sgp22_PrepareDeviceChangeResponseError,
    &ett_sgp22_VerifyDeviceChangeRequest_U,
    &ett_sgp22_SmdpSigned5,
    &ett_sgp22_DeviceChangeResponse,
    &ett_sgp22_DeviceChangeData,
    &ett_sgp22_EncryptedDeviceChangeData,
    &ett_sgp22_T_sequenceOf87,
    &ett_sgp22_VerifyDeviceChangeResponse_U,
    &ett_sgp22_VerifySmdpResponseRequest_U,
    &ett_sgp22_SmdpSigned6,
    &ett_sgp22_T_requestSpecificData_01,
    &ett_sgp22_T_retryData,
    &ett_sgp22_VerifySmdpResponseResponse_U,
    &ett_sgp22_VerifyProfileRecoveryRequest_U,
    &ett_sgp22_VerifyProfileRecoveryResponse_U,
    &ett_sgp22_E4ERequest_U,
    &ett_sgp22_T_startDownload,
    &ett_sgp22_T_confirmDownload,
    &ett_sgp22_T_enableProfile,
    &ett_sgp22_T_disableProfile,
    &ett_sgp22_T_deleteProfile,
    &ett_sgp22_T_euiccMemReset,
    &ett_sgp22_T_pollRpmPackage,
    &ett_sgp22_T_confirmRpmPackage,
    &ett_sgp22_E4EResponse_U,
    &ett_sgp22_T_resultData,
    &ett_sgp22_T_startDownloadResponse,
    &ett_sgp22_T_listProfilesResponse,
    &ett_sgp22_T_listProfilesResponse_item,
    &ett_sgp22_T_pollRpmPackageResponse,
    &ett_sgp22_T_confirmDownloadResponse,
    &ett_sgp22_RemoteProfileProvisioningRequest_U,
    &ett_sgp22_RemoteProfileProvisioningResponse_U,
    &ett_sgp22_InitiateAuthenticationRequest_U,
    &ett_sgp22_InitiateAuthenticationResponse_U,
    &ett_sgp22_InitiateAuthenticationOkEs9,
    &ett_sgp22_AuthenticateClientRequest_U,
    &ett_sgp22_AuthenticateClientResponseEs9_U,
    &ett_sgp22_AuthenticateClientOk,
    &ett_sgp22_AuthenticateClientOkRpm,
    &ett_sgp22_AuthenticateClientOkDeviceChange,
    &ett_sgp22_AuthenticateClientOkDelayedDeviceChange,
    &ett_sgp22_GetBoundProfilePackageRequest_U,
    &ett_sgp22_GetBoundProfilePackageResponse_U,
    &ett_sgp22_GetBoundProfilePackageOk,
    &ett_sgp22_HandleNotification_U,
    &ett_sgp22_CancelSessionRequestEs9_U,
    &ett_sgp22_CancelSessionResponseEs9_U,
    &ett_sgp22_CancelSessionOk,
    &ett_sgp22_AuthenticateClientResponseEs11_U,
    &ett_sgp22_AuthenticateClientOkEs11V2,
    &ett_sgp22_SEQUENCE_OF_EventRecord,
    &ett_sgp22_EventRecord,
    &ett_sgp22_AuthenticateClientOkEs11V3,
    &ett_sgp22_CheckEventRequest_U,
    &ett_sgp22_CheckEventResponse_U,
    &ett_sgp22_CheckEventOk,
    &ett_sgp22_ConfirmDeviceChangeRequest_U,
    &ett_sgp22_ConfirmDeviceChangeResponse_U,
    &ett_sgp22_ConfirmDeviceChangeOk,
    &ett_sgp22_CheckProgressRequest_U,
    &ett_sgp22_CheckProgressResponse_U,
    &ett_sgp22_CheckProgressOk,
  };

  proto_sgp22 = proto_register_protocol(PNAME, PSNAME, PFNAME);
  proto_register_field_array(proto_sgp22, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));

  sgp22_handle = register_dissector("sgp22", dissect_sgp22, proto_sgp22);

  register_dissector_table("sgp22.request", "SGP.22 Request", proto_sgp22, FT_UINT16, BASE_HEX);
  register_dissector_table("sgp22.response", "SGP.22 Response", proto_sgp22, FT_UINT16, BASE_HEX);
}

void proto_reg_handoff_sgp22(void)
{
  oid_add_from_string("id-rsp", id_rsp);
  oid_add_from_string("id-rsp-cert-objects", id_rsp_cert_objects);
  oid_add_from_string("id-rspRole", id_rspRole);
  oid_add_from_string("id-rspRole-ci", id_rspRole_ci);
  oid_add_from_string("id-rspRole-ciSubCa", id_rspRole_ciSubCa);
  oid_add_from_string("id-rspRole-eum", id_rspRole_eum);
  oid_add_from_string("id-rspRole-eumSubCa", id_rspRole_eumSubCa);
  oid_add_from_string("id-rspRole-euicc", id_rspRole_euicc);
  oid_add_from_string("id-rspRole-dpSubCa", id_rspRole_dpSubCa);
  oid_add_from_string("id-rspRole-dp-tls", id_rspRole_dp_tls);
  oid_add_from_string("id-rspRole-dp-auth", id_rspRole_dp_auth);
  oid_add_from_string("id-rspRole-dp-pb", id_rspRole_dp_pb);
  oid_add_from_string("id-rspRole-dsSubCa", id_rspRole_dsSubCa);
  oid_add_from_string("id-rspRole-ds-tls", id_rspRole_ds_tls);
  oid_add_from_string("id-rspRole-ds-auth", id_rspRole_ds_auth);
  oid_add_from_string("id-rspRole-euicc-v2", id_rspRole_euicc_v2);
  oid_add_from_string("id-rspRole-eum-v2", id_rspRole_eum_v2);
  oid_add_from_string("id-rspRole-dp-tls-v2", id_rspRole_dp_tls_v2);
  oid_add_from_string("id-rspRole-dp-auth-v2", id_rspRole_dp_auth_v2);
  oid_add_from_string("id-rspRole-dp-pb-v2", id_rspRole_dp_pb_v2);
  oid_add_from_string("id-rspRole-ds-tls-v2", id_rspRole_ds_tls_v2);
  oid_add_from_string("id-rspRole-ds-auth-v2", id_rspRole_ds_auth_v2);
  oid_add_from_string("id-rsp-extensions", id_rsp_extensions);
  oid_add_from_string("id-rsp-extension-permitted-eins", id_rsp_extension_permitted_eins);

  dissector_add_for_decode_as("media_type", sgp22_handle);

  register_ber_oid_dissector("2.23.146.1.2.2.0", dissect_PermittedEins_PDU, proto_sgp22, "id-rsp-extension-permitted-eins");
  dissector_add_uint("sgp22.request", 0xE0, create_dissector_handle(dissect_ISDRProprietaryApplicationTemplate_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xE3, create_dissector_handle(dissect_ProfileInfo_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xE4, create_dissector_handle(dissect_E4ERequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xE4, create_dissector_handle(dissect_E4EResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF20, create_dissector_handle(dissect_GetEuiccInfo1Request_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF20, create_dissector_handle(dissect_EUICCInfo1_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF21, create_dissector_handle(dissect_PrepareDownloadRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF21, create_dissector_handle(dissect_PrepareDownloadResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF22, create_dissector_handle(dissect_GetEuiccInfo2Request_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF22, create_dissector_handle(dissect_EUICCInfo2_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF23, create_dissector_handle(dissect_InitialiseSecureChannelRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF24, create_dissector_handle(dissect_ConfigureISDPRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF25, create_dissector_handle(dissect_StoreMetadataRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF26, create_dissector_handle(dissect_ReplaceSessionKeysRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF28, create_dissector_handle(dissect_ListNotificationRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF28, create_dissector_handle(dissect_ListNotificationResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF29, create_dissector_handle(dissect_SetNicknameRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF29, create_dissector_handle(dissect_SetNicknameResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF2A, create_dissector_handle(dissect_UpdateMetadataRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF2B, create_dissector_handle(dissect_RetrieveNotificationsListRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF2B, create_dissector_handle(dissect_RetrieveNotificationsListResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF2D, create_dissector_handle(dissect_ProfileInfoListRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF2D, create_dissector_handle(dissect_ProfileInfoListResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF2E, create_dissector_handle(dissect_GetEuiccChallengeRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF2E, create_dissector_handle(dissect_GetEuiccChallengeResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF2F, create_dissector_handle(dissect_NotificationMetadata_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF30, create_dissector_handle(dissect_NotificationSentRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF30, create_dissector_handle(dissect_NotificationSentResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF31, create_dissector_handle(dissect_EnableProfileRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF31, create_dissector_handle(dissect_EnableProfileResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF32, create_dissector_handle(dissect_DisableProfileRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF32, create_dissector_handle(dissect_DisableProfileResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF33, create_dissector_handle(dissect_DeleteProfileRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF33, create_dissector_handle(dissect_DeleteProfileResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF34, create_dissector_handle(dissect_EuiccMemoryResetRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF34, create_dissector_handle(dissect_EuiccMemoryResetResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF36, create_dissector_handle(dissect_BoundProfilePackage_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF37, create_dissector_handle(dissect_ProfileInstallationResult_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF38, create_dissector_handle(dissect_AuthenticateServerRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF38, create_dissector_handle(dissect_AuthenticateServerResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF39, create_dissector_handle(dissect_InitiateAuthenticationRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF39, create_dissector_handle(dissect_InitiateAuthenticationResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF3A, create_dissector_handle(dissect_GetBoundProfilePackageRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF3A, create_dissector_handle(dissect_GetBoundProfilePackageResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF3B, create_dissector_handle(dissect_AuthenticateClientRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF3B, create_dissector_handle(dissect_AuthenticateClientResponseEs9_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF3C, create_dissector_handle(dissect_EuiccConfiguredDataRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF3C, create_dissector_handle(dissect_EuiccConfiguredDataResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF3D, create_dissector_handle(dissect_HandleNotification_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF3E, create_dissector_handle(dissect_GetEuiccDataRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF3E, create_dissector_handle(dissect_GetEuiccDataResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF3F, create_dissector_handle(dissect_SetDefaultDpAddressRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF3F, create_dissector_handle(dissect_SetDefaultDpAddressResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF40, create_dissector_handle(dissect_AuthenticateClientResponseEs11_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF41, create_dissector_handle(dissect_CancelSessionRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF41, create_dissector_handle(dissect_CancelSessionResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF42, create_dissector_handle(dissect_LpaeActivationRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF42, create_dissector_handle(dissect_LpaeActivationResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF43, create_dissector_handle(dissect_GetRatRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF43, create_dissector_handle(dissect_GetRatResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF44, create_dissector_handle(dissect_LoadRpmPackageRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF44, create_dissector_handle(dissect_LoadRpmPackageResult_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF45, create_dissector_handle(dissect_VerifySmdsResponseRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF45, create_dissector_handle(dissect_VerifySmdsResponseResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF46, create_dissector_handle(dissect_CheckEventRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF46, create_dissector_handle(dissect_CheckEventResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF4A, create_dissector_handle(dissect_AlertData_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF4A, create_dissector_handle(dissect_AlertData_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF4B, create_dissector_handle(dissect_VerifyDeviceChangeRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF4B, create_dissector_handle(dissect_VerifyDeviceChangeResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF4C, create_dissector_handle(dissect_ConfirmDeviceChangeRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF4C, create_dissector_handle(dissect_ConfirmDeviceChangeResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF4D, create_dissector_handle(dissect_PrepareDeviceChangeRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF4D, create_dissector_handle(dissect_PrepareDeviceChangeRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF60, create_dissector_handle(dissect_VerifySmdpResponseRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF60, create_dissector_handle(dissect_VerifySmdpResponseResponse_PDU, proto_sgp22));
  dissector_add_uint("sgp22.request", 0xBF62, create_dissector_handle(dissect_VerifyProfileRecoveryRequest_PDU, proto_sgp22));
  dissector_add_uint("sgp22.response", 0xBF62, create_dissector_handle(dissect_VerifyProfileRecoveryResponse_PDU, proto_sgp22));

}
