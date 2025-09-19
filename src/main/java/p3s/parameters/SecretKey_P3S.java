package p3s.parameters;

import p3s.pch.parameters.SecretKey_PCH;
import p3s.sps.SecretKey_SPS;

public class SecretKey_P3S {
    SecretKey_PCH sk_pch;
    SecretKey_SPS sk_sign;

    public SecretKey_P3S(SecretKey_PCH sk_pch, SecretKey_SPS sk_sign) {
        this.sk_pch = sk_pch;
        this.sk_sign = sk_sign;
    }

    public SecretKey_PCH getSk_pch() {
        return sk_pch;
    }

    public SecretKey_SPS getSk_sign() {
        return sk_sign;
    }


}
