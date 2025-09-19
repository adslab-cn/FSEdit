package p3s.pch.chet.parameters;


import basic.SerializeUtils;
import p3s.pch.chet.ch_rsa.Parameters.PublicKey_CH_RSA;
import p3s.pch.chet.ch_rsa.Parameters.SecretKey_CH_RSA;

import java.io.Serializable;
import java.math.BigInteger;


public class HashResult_CHET implements Serializable {
    private transient BigInteger h1 ;
    byte[] h1Byte ;
    private transient BigInteger h2 ;
    byte[] h2Byte ;
    private transient BigInteger r1 ;
    byte[] r1Byte ;
    private transient BigInteger r2 ;
    byte[] r2Byte ;

    private transient PublicKey_CH_RSA pk1 ;
    byte[] pk1Byte ;
    private transient PublicKey_CH_RSA pk2 ;
    byte[] pk2Byte ;

    private transient SecretKey_CH_RSA etd;

    public SecretKey_CH_RSA getEtd() {
        return etd;
    }

    public void setEtd(SecretKey_CH_RSA etd) {
        this.etd = etd;
    }

    public BigInteger getH1() {
        return h1;
    }

    public BigInteger getH2() {
        return h2;
    }

    public BigInteger getR1() {
        return r1;
    }

    public BigInteger getR2() {
        return r2;
    }

    public PublicKey_CH_RSA getPk1() {
        return pk1;
    }

    public PublicKey_CH_RSA getPk2() {
        return pk2;
    }

    public HashResult_CHET(BigInteger h1, BigInteger h2, BigInteger r1, BigInteger r2, PublicKey_CH_RSA pk1, PublicKey_CH_RSA pk2) {
        this.h1 = h1;
        h1Byte=this.h1.toByteArray();
        this.h2 = h2;
        h2Byte=this.h2.toByteArray();
        this.r1 = r1;
        r1Byte=this.r1.toByteArray();
        this.r2 = r2;
        r2Byte=this.r2.toByteArray();
        this.pk1 = pk1;
        pk1Byte=SerializeUtils.serializeToByte(pk1);
        this.pk2 = pk2;
        pk2Byte=SerializeUtils.serializeToByte(pk2);
    }

    public HashResult_CHET(BigInteger h1, BigInteger h2, BigInteger r1, BigInteger r2, PublicKey_CH_RSA pk1, PublicKey_CH_RSA pk2, SecretKey_CH_RSA etd) {
        this.h1 = h1;
        h1Byte=this.h1.toByteArray();
        this.h2 = h2;
        h2Byte=this.h2.toByteArray();
        this.r1 = r1;
        r1Byte=this.r1.toByteArray();
        this.r2 = r2;
        r2Byte=this.r2.toByteArray();
        this.pk1 = pk1;
        pk1Byte=SerializeUtils.serializeToByte(pk1);
        this.pk2 = pk2;
        pk2Byte=SerializeUtils.serializeToByte(pk2);
        this.etd = etd;
    }
}
