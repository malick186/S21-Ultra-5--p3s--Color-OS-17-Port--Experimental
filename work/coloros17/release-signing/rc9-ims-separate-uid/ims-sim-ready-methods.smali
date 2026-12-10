.method public static isPhoneServiceReady()Z
    .locals 1

    const-string v0, "phone"
    invoke-static {v0}, Landroid/os/ServiceManager;->checkService(Ljava/lang/String;)Landroid/os/IBinder;
    move-result-object v0
    if-eqz v0, :unavailable
    invoke-interface {v0}, Landroid/os/IBinder;->isBinderAlive()Z
    move-result v0
    return v0

    :unavailable
    const/4 v0, 0x0
    return v0
.end method

.method public static simOperator(Ljava/lang/String;I)Ljava/lang/String;
    .locals 4

    const-string v0, "[0-9]{5,6}"
    if-eqz p0, :read_slot
    invoke-virtual {p0, v0}, Ljava/lang/String;->matches(Ljava/lang/String;)Z
    move-result v1
    if-eqz v1, :read_slot
    return-object p0

    :read_slot
    const-string v1, ""
    if-ltz p1, :unknown
    const-string v2, "gsm.sim.operator.numeric"
    invoke-static {v2, v1}, Landroid/os/SystemProperties;->get(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2
    const-string v3, ","
    const/4 p0, -0x1
    invoke-virtual {v2, v3, p0}, Ljava/lang/String;->split(Ljava/lang/String;I)[Ljava/lang/String;
    move-result-object v2
    array-length v3, v2
    if-ge p1, v3, :unknown
    aget-object v2, v2, p1
    invoke-virtual {v2, v0}, Ljava/lang/String;->matches(Ljava/lang/String;)Z
    move-result v3
    if-eqz v3, :unknown
    return-object v2

    :unknown
    return-object v1
.end method
