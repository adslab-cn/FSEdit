package fceds.FCEDS;

import basic.FAME.FAMECipherText;
import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import basic.EQS.EQSSignature;
import fceds.tabs.TABSSignature;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class TDSCSignature implements Serializable {
    private EQSSignature u;
    private EQSSignature n;
    private transient List<Element> sigma_i;
    byte[][] sigma_iByte;
    private transient ArrayList<Element> Xi;//EQS签名消息
    byte[][] XiByte;
    private transient ArrayList<Element> Yi;
    byte[][] YiByte;
    private FAMECipherText C;
    private TABSSignature sigma_ABS;

    private transient List<Element> zeTa_i;
    private transient String message;
    private transient List<byte[]> messageByte;

    public void setSigma_i(List<Element> sigma_i) {
        this.sigma_i = sigma_i;
        this.sigma_iByte = new byte[this.sigma_i.size()][];
        for (int i = 0; i < this.sigma_i.size(); i++) {
            this.sigma_iByte[i] = this.sigma_i.get(i).toBytes();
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
