"""VoIP.ms API method catalogue.

Method names follow the public VoIP.ms REST/WSDL surface. Parameters are
passed through as documented by VoIP.ms in the customer portal; this server
does not invent parameter schemas for methods whose full reference is
portal-only. Risk classification is local policy, not a VoIP.ms claim.
"""
from __future__ import annotations

# Wire method names (camelCase as sent to rest.php).
METHODS: tuple[str, ...] = (
    # General, balance, clients, payments
    "getIP", "getBalance", "getTransactionHistory", "getServersInfo",
    "getCountries", "getProvinces", "getStates", "getLanguages",
    "getLocales", "getTimezones", "getRoutes", "getTerminationRates",
    "getRates", "getCarriers", "getLockInternational",
    "getBalanceManagement", "getClients", "getClientPackages",
    "getClientThreshold", "getCharges", "getDeposits", "getPackages",
    "getResellerBalance", "getResellerCDR", "getResellerSMS",
    "getResellerMMS", "addCharge", "addPayment", "setClient",
    "setClientThreshold", "signupClient", "delClient",
    # Subaccounts and account options
    "getSubAccounts", "createSubAccount", "setSubAccount",
    "delSubAccount", "getRegistrationStatus", "getAllowedCodecs",
    "getAuthTypes", "getDeviceTypes", "getDTMFModes", "getNAT",
    "getProtocols", "getMusicOnHold", "setMusicOnHold",
    "delMusicOnHold", "getLocations", "setLocation", "delLocation",
    # DIDs: search, order, configure, cancel
    "getDIDsInfo", "getDIDCountries", "getDIDsCAN", "getDIDsUSA",
    "getDIDsInternationalGeographic", "getDIDsInternationalNational",
    "getDIDsInternationalTollFree", "getRateCentersCAN",
    "getRateCentersUSA", "getInternationalTypes", "searchDIDsCAN",
    "searchDIDsUSA", "searchTollFreeCANUS", "searchTollFreeUSA",
    "searchVanity", "getBackOrders", "backOrderDIDCAN",
    "backOrderDIDUSA", "orderDID", "orderDIDInternationalGeographic",
    "orderDIDInternationalNational", "orderDIDInternationalTollFree",
    "orderDIDVirtual", "orderTollFree", "orderVanity", "cancelDID",
    "connectDID", "unconnectDID", "assignDIDvPRI", "removeDIDvPRI",
    "getDIDvPRI", "getVPRIs", "setDIDInfo", "setDIDRouting",
    "setDIDPOP", "setDIDBillingType", "setDIDVoicemail",
    "getPortability",
    # Routing features: IVR, ring groups, queues, forwarding, conditions
    "getIVRs", "setIVR", "delIVR", "getRingGroups", "setRingGroup",
    "delRingGroup", "getRingStrategies", "getQueues", "setQueue",
    "delQueue", "getStaticMembers", "setStaticMember",
    "delStaticMember", "getJoinWhenEmptyTypes",
    "getReportEstimatedHoldTime", "getForwardings", "setForwarding",
    "delForwarding", "getTimeConditions", "setTimeCondition",
    "delTimeCondition", "getCallerIDFiltering",
    "setCallerIDFiltering", "delCallerIDFiltering", "getCallHuntings",
    "setCallHunting", "delCallHunting", "getCallParking",
    "setCallParking", "delCallParking", "getPhonebook",
    "setPhonebook", "delPhonebook", "getPhonebookGroups",
    "setPhonebookGroup", "delPhonebookGroup",
    # Callback, DISA, SIP URI
    "getCallbacks", "setCallback", "delCallback", "getDISAs",
    "setDISA", "delDISA", "getSIPURIs", "setSIPURI", "delSIPURI",
    # Voicemail and recordings
    "getVoicemails", "createVoicemail", "setVoicemail", "delVoicemail",
    "getVoicemailMessages", "getVoicemailMessageFile",
    "getVoicemailFolders", "getVoicemailSetups",
    "getVoicemailAttachmentFormats", "getVoicemailTranscriptions",
    "getPlayInstructions", "markListenedVoicemailMessage",
    "markUrgentVoicemailMessage", "moveFolderVoicemailMessage",
    "sendVoicemailEmail", "delMessages", "getRecordings",
    "getRecordingFile", "setRecording", "delRecording",
    "getCallRecordings", "getCallRecording", "delCallRecording",
    "sendCallRecordingEmail", "getCallTranscriptions",
    # SMS and MMS
    "getSMS", "sendSMS", "deleteSMS", "setSMS", "getMMS", "sendMMS",
    "deleteMMS", "getMediaMMS",
    # Fax
    "getFAXNumbersInfo", "getFAXMessages", "getFAXMessagePDF",
    "getFAXFolders", "getFAXNumbersPortability", "getFAXProvinces",
    "getFAXStates", "getFAXRateCentersCAN", "getFAXRateCentersUSA",
    "searchFAXAreaCodeCAN", "searchFAXAreaCodeUSA", "orderFAXNumber",
    "cancelFAXNumber", "connectFAX", "unconnectFAX",
    "setFAXNumberInfo", "setFAXNumberEmail",
    "setFAXNumberURLCallback", "getEmailToFAX", "setEmailToFAX",
    "delEmailToFAX", "setFAXFolder", "delFAXFolder",
    "deleteFAXMessage", "moveFAXMessage", "mailFAXMessagePDF",
    "sendFAXMessage",
    # CDR and calls
    "getCDR", "getCallAccounts", "getCallBilling", "getCallTypes",
    # Conference
    "getConference", "setConference", "delConference",
    "getConferenceMembers", "setConferenceMember",
    "addMemberToConference", "delConferenceMember",
    "delMemberFromConference", "getConferenceRecordings",
    "getConferenceRecordingFile",
    # e911
    "e911AddressTypes", "e911Info", "e911Validate", "e911Provision",
    "e911ProvisionManually", "e911Update", "e911Cancel",
    # LNP porting
    "getLNPList", "getLNPListStatus", "getLNPDetails", "getLNPStatus",
    "getLNPNotes", "getLNPAttachList", "getLNPAttach", "addLNPPort",
    "addLNPFile",
)

_READ_PREFIXES = ("get", "search")
_READ_EXACT = {"e911AddressTypes", "e911Info", "e911Validate"}
_SPEND_PREFIXES = ("order", "backOrder", "send", "addPayment",
                   "addCharge", "signup", "addLNP")
_SPEND_EXACT = {"e911Provision", "e911ProvisionManually", "connectDID",
                "connectFAX", "assignDIDvPRI"}
_DELETE_PREFIXES = ("del", "delete", "cancel", "remove", "unconnect")
_DELETE_EXACT = {"e911Cancel"}


def risk(method: str) -> str:
    """Classify a method: read, write, spend, send, or delete."""
    if method in _READ_EXACT or method.startswith(_READ_PREFIXES):
        return "read"
    if method in _DELETE_EXACT or method.startswith(_DELETE_PREFIXES):
        return "delete"
    if method.startswith("send") or method.startswith("mail"):
        return "send"
    if method in _SPEND_EXACT or method.startswith(_SPEND_PREFIXES):
        return "spend"
    return "write"


def domain(method: str) -> str:
    m = method.lower()
    for key, name in (
        ("voicemail", "voicemail"), ("fax", "fax"), ("sms", "sms"),
        ("mms", "sms"), ("ivr", "routing"), ("ringgroup", "routing"),
        ("queue", "routing"), ("callback", "callback"),
        ("disa", "disa"), ("sipuri", "sip_uri"), ("cdr", "cdr"),
        ("recording", "recordings"), ("subaccount", "subaccounts"),
        ("balance", "balance"), ("did", "dids"), ("e911", "e911"),
        ("lnp", "lnp"), ("conference", "conference"),
        ("client", "clients"), ("forwarding", "routing"),
        ("timecondition", "routing"), ("phonebook", "phonebook"),
    ):
        if key in m:
            return name
    return "general"


CATALOG: dict[str, dict[str, str]] = {
    m: {"method": m, "risk": risk(m), "domain": domain(m)}
    for m in METHODS
}
assert len(CATALOG) == len(METHODS), "duplicate method in catalogue"
