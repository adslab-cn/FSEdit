package mytest.sp_absc;

import basic.EQS.EQSSignature;
import basic.FAME.FAMECipherText;
import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;
import mytest.sp_absc.PABS.PABSSignature;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@Getter
@Setter
@AllArgsConstructor
public class PABSCCipherText implements Serializable {
    private EQSSignature u;
    private EQSSignature n;
    private transient List<Element> sigma_i;
    byte[][] sigma_iByte;
    private transient ArrayList<Element> Xi;//EQS签名消息
    byte[][] XiByte;
    private transient ArrayList<Element> Yi;
    byte[][] YiByte;
    private FAMECipherText C;
    private FAMECipherText C_a;
    PABSSignature pabsSignature;

    private transient List<Element> zeTa_i;
    private transient String message;
    private transient List<byte[]> messageByte;

    public PABSCCipherText(EQSSignature u, EQSSignature n, List<Element> sigma_i, ArrayList<Element> Xi, ArrayList<Element> Yi, FAMECipherText C, PABSSignature pabsSignature){
        this.u = u;
        this.n = n;
        this.sigma_i = sigma_i;
        this.sigma_iByte = new byte[this.sigma_i.size()][];
        for(int i =0;i<this.sigma_i.size();i++){
            this.sigma_iByte[i] = this.sigma_i.get(i).toBytes();
        }
        this.Xi = Xi;
        this.XiByte = new byte[this.Xi.size()][];
        for(int i =0;i<this.Xi.size();i++){
            this.XiByte[i] = this.Xi.get(i).toBytes();
        }
        this.Yi = Yi;
        this.YiByte = new byte[this.Yi.size()][];
        for(int i =0;i<this.Yi.size();i++){
            this.YiByte[i] = this.Yi.get(i).toBytes();
        }
        this.C = C;
        this.pabsSignature = pabsSignature;
    }
}
