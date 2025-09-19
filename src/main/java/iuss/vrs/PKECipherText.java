package iuss.vrs;

import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;

public class PKECipherText  implements CipherParameters,Serializable {
    private transient Element c1;
    byte[] c1Byte;
    private transient Element c2;
    byte[] c2Byte;
    private transient byte[] cipherText;
    public void setC1(Element c1){
        this.c1 = c1;
        this.c1Byte = this.c1.toBytes();
    }
    public void setC2(Element c2){
        this.c2 = c2;
        this.c2Byte = this.c2.toBytes();
    }

    public Element getC1() {
        return c1;
    }

    public Element getC2() {
        return c2;
    }

    public byte[] getCipherText() {
        return cipherText;
    }

    public void setCipherText(byte[] cipherText) {
        this.cipherText = cipherText;
    }
}
