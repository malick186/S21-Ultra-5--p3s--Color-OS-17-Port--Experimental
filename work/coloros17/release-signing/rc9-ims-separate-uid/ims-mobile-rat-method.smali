.method public static resolveMobileRat(Landroid/content/Context;II)I
    .locals 4

    # Preserve known RATs, including ePDG. Unknown RAT alone can use a fresh WWAN snapshot.
    if-nez p2, :keep

    invoke-static {p1}, Landroid/telephony/SubscriptionManager;->getSubscriptionId(I)I
    move-result v0
    invoke-static {v0}, Landroid/telephony/SubscriptionManager;->isValidSubscriptionId(I)Z
    move-result v1
    if-eqz v1, :keep

    const-class v1, Landroid/telephony/TelephonyManager;
    invoke-virtual {p0, v1}, Landroid/content/Context;->getSystemService(Ljava/lang/Class;)Ljava/lang/Object;
    move-result-object v1
    check-cast v1, Landroid/telephony/TelephonyManager;
    if-eqz v1, :keep

    :try_start
    invoke-virtual {v1, v0}, Landroid/telephony/TelephonyManager;->createForSubscriptionId(I)Landroid/telephony/TelephonyManager;
    move-result-object v1
    invoke-virtual {v1}, Landroid/telephony/TelephonyManager;->getServiceState()Landroid/telephony/ServiceState;
    move-result-object v1
    :try_end
    .catch Ljava/lang/SecurityException; {:try_start .. :try_end} :restricted
    if-eqz v1, :keep

    const/4 v2, 0x2
    const/4 v3, 0x1
    invoke-virtual {v1, v2, v3}, Landroid/telephony/ServiceState;->getNetworkRegistrationInfo(II)Landroid/telephony/NetworkRegistrationInfo;
    move-result-object v1
    if-eqz v1, :keep
    invoke-virtual {v1}, Landroid/telephony/NetworkRegistrationInfo;->isNetworkRegistered()Z
    move-result v2
    if-eqz v2, :keep
    invoke-virtual {v1}, Landroid/telephony/NetworkRegistrationInfo;->getAccessNetworkTechnology()I
    move-result v2
    return v2

    :restricted
    move-exception v0
    :keep
    return p2
.end method

.method public static setImsWifiPowerHint(Landroid/content/Context;Z)V
    .locals 1

    :try_start
    invoke-static {p0, p1}, Lcom/sec/ims/extensions/WiFiManagerExt;->setMaxDtimInSuspendMode(Landroid/content/Context;Z)V
    :try_end
    .catch Ljava/lang/NoClassDefFoundError; {:try_start .. :try_end} :unsupported
    .catch Ljava/lang/NoSuchMethodError; {:try_start .. :try_end} :unsupported
    return-void

    :unsupported
    move-exception v0
    # RC9 has no Samsung Wi-Fi power extension. Continue reporting IMS state.
    return-void
.end method

.method public static snapshotStatus(Landroid/telephony/ServiceState;)I
    .locals 1

    :try_start
    invoke-virtual {p0}, Landroid/telephony/ServiceState;->getSnapshotStatus()I
    move-result v0
    :try_end
    .catch Ljava/lang/NoSuchMethodError; {:try_start .. :try_end} :unavailable
    return v0

    :unavailable
    move-exception v0
    # Preserve the same inactive default used by a newly created IMS NetworkState.
    sget v0, Lcom/sec/ims/extensions/ServiceStateExt;->SNAPSHOT_STATUS_DEACTIVATED:I
    return v0
.end method
