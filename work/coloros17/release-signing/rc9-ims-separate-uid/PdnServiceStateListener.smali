.class final Lcom/sec/internal/ims/core/PdnServiceStateListener;
.super Landroid/telephony/TelephonyCallback;
.implements Landroid/telephony/TelephonyCallback$ServiceStateListener;

.field private final target:Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;

.method constructor <init>(Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;)V
    .locals 0

    invoke-direct {p0}, Landroid/telephony/TelephonyCallback;-><init>()V
    iput-object p1, p0, Lcom/sec/internal/ims/core/PdnServiceStateListener;->target:Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;
    return-void
.end method

.method public onServiceStateChanged(Landroid/telephony/ServiceState;)V
    .locals 1

    iget-object v0, p0, Lcom/sec/internal/ims/core/PdnServiceStateListener;->target:Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;
    invoke-virtual {v0, p1}, Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;->onServiceStateChanged(Landroid/telephony/ServiceState;)V
    return-void
.end method
