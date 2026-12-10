.class final Lcom/sec/internal/ims/core/InitialWwanServiceState;
.super Ljava/lang/Object;
.implements Ljava/lang/Runnable;

.field private final context:Landroid/content/Context;
.field private final callback:Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;

.method constructor <init>(Landroid/content/Context;Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;)V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    iput-object p1, p0, Lcom/sec/internal/ims/core/InitialWwanServiceState;->context:Landroid/content/Context;
    iput-object p2, p0, Lcom/sec/internal/ims/core/InitialWwanServiceState;->callback:Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;
    return-void
.end method

.method public run()V
    .locals 4

    iget-object v0, p0, Lcom/sec/internal/ims/core/InitialWwanServiceState;->context:Landroid/content/Context;
    const-class v1, Landroid/telephony/TelephonyManager;
    invoke-virtual {v0, v1}, Landroid/content/Context;->getSystemService(Ljava/lang/Class;)Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Landroid/telephony/TelephonyManager;
    if-eqz v0, :done

    iget-object v1, p0, Lcom/sec/internal/ims/core/InitialWwanServiceState;->callback:Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;
    invoke-virtual {v1}, Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;->getSubId()I
    move-result v2

    :try_start
    invoke-virtual {v0, v2}, Landroid/telephony/TelephonyManager;->createForSubscriptionId(I)Landroid/telephony/TelephonyManager;
    move-result-object v0
    invoke-virtual {v0}, Landroid/telephony/TelephonyManager;->getServiceState()Landroid/telephony/ServiceState;
    move-result-object v0
    :try_end
    .catch Ljava/lang/SecurityException; {:try_start .. :try_end} :denied

    if-eqz v0, :done
    const/4 v2, 0x2
    const/4 v3, 0x1
    invoke-virtual {v0, v2, v3}, Landroid/telephony/ServiceState;->getNetworkRegistrationInfo(II)Landroid/telephony/NetworkRegistrationInfo;
    move-result-object v2
    if-eqz v2, :done
    invoke-virtual {v2}, Landroid/telephony/NetworkRegistrationInfo;->isNetworkRegistered()Z
    move-result v2
    if-eqz v2, :done
    invoke-virtual {v1, v0}, Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;->onServiceStateChanged(Landroid/telephony/ServiceState;)V
    goto :done

    :denied
    move-exception v0
    :done
    return-void
.end method
