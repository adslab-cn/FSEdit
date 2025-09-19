package p3s.pch.abe.Parameters;

public class MasterKeyPair_FAME {
    MasterPublicKey_FAME mpk_FAME ;
    MasterSecretKey_FAME msk_FAME ;

    public MasterPublicKey_FAME getMpk_FAME() {
        return mpk_FAME;
    }

    public MasterSecretKey_FAME getMsk_FAME() {
        return msk_FAME;
    }

    public MasterKeyPair_FAME(MasterPublicKey_FAME mpk_FAME, MasterSecretKey_FAME msk_FAME) {
        this.mpk_FAME = mpk_FAME;
        this.msk_FAME = msk_FAME;
    }
}
