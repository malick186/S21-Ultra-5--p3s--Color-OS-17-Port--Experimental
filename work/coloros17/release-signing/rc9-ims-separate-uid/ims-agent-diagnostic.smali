.method public static logAgentEntry()V
    .locals 2
    const-string v0, "P3sImsAgent"
    const-string v1, "Entered SIP agent PANI generation"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method

.method public static logRegisterSettings()V
    .locals 2
    const-string v0, "P3sImsAgent"
    const-string v1, "Registration read Android radio settings"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method

.method public static logRegisterPreflight()V
    .locals 2
    const-string v0, "P3sImsAgent"
    const-string v1, "Registration preflight returned"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method

.method public static logRegisterIdentity()V
    .locals 2
    const-string v0, "P3sImsAgent"
    const-string v1, "Registration private-identity lookup returned"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method

.method public static logRegisterInstance()V
    .locals 2
    const-string v0, "P3sImsAgent"
    const-string v1, "Registration instance lookup returned"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method

.method public static logPaniPresence(Ljava/lang/String;)V
    .locals 2
    const-string v0, "P3sImsAgent"
    invoke-static {p0}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z
    move-result v1
    if-eqz v1, :present
    const-string v1, "PANI unavailable"
    goto :log
    :present
    const-string v1, "PANI available"
    :log
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method

.method public static logAgentResult(I)V
    .locals 3
    new-instance v0, Ljava/lang/StringBuilder;
    const-string v1, "SIP agent create result "
    invoke-direct {v0, v1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V
    invoke-virtual {v0, p0}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v2
    const-string v0, "P3sImsAgent"
    invoke-static {v0, v2}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    return-void
.end method
