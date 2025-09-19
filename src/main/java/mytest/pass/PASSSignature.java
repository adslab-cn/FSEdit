package mytest.pass;

import basic.EQS.EQSSignature;
import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.Setter;
import mytest.sp_absc.PABS.PABSSignature;
import mytest.pass.TOABS.TOABSSignature;
import mytest.pun31.Pun31CipherText;
import fceds.CPABE.FAMECipherText;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;


@Setter
@Getter
public class PASSSignature implements Serializable {
    private EQSSignature u;
    private EQSSignature n;
    private transient List<Element> Zi;
    byte[][] ZiByte;
    private transient ArrayList<Element> Xi;//EQS签名消息
    byte[][] XiByte;
    private transient ArrayList<Element> Yi;
    byte[][] YiByte;

    private transient Pun31CipherText C;//used for PASS
    private transient TOABSSignature sigma_TOABS;//used for PASS

    private FAMECipherText fameCipherText;//used for SP-ABSC
    private PABSSignature pabsSignature;//used for SP-ABSC

    private transient byte[] aesCipher;
    private transient List<Element> zeTa_i;
    private transient String message;
    private transient List<byte[]> messageByte;

    public void setZi(List<Element> Zi) {
        this.Zi = Zi;
        this.ZiByte = new byte[this.Zi.size()][];
        for (int i = 0; i < this.Zi.size(); i++) {
            this.ZiByte[i] = this.Zi.get(i).toBytes();
        }
    }

    public void setXi(ArrayList<Element> Xi) {
        this.Xi = Xi;
        this.XiByte = new byte[this.Xi.size()][];
        for (int i = 0; i < this.Xi.size(); i++) {
            this.XiByte[i] = this.Xi.get(i).toBytes();
        }
    }

    public void setYi(ArrayList<Element> Yi) {
        this.Yi = Yi;
        this.YiByte = new byte[this.Yi.size()][];
        for (int i = 0; i < this.Yi.size(); i++) {
            this.YiByte[i] = this.Yi.get(i).toBytes();
        }
    }

}
