package basic.EQS;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class EQSPublicKey implements CipherParameters, Serializable {
    private transient Element X;
    byte[] byteX;
    private transient ArrayList<Element> Xi;
    byte[][] byteXi;

    public void setX(Element X) {
        this.X = X;
        this.byteX = this.X.toBytes();
    }

    public void setXi(ArrayList<Element> Xi) {
        this.Xi = Xi;
        this.byteXi = new byte[this.Xi.size()][];
        for (int i = 0; i < this.Xi.size(); i++) {
            byteXi[i] = this.Xi.get(i).toBytes();
        }
    }
    public int getLen(){
        int len =byteX.length;
        for (int i=0;i<byteXi.length;i++){
            len+=byteXi[i].length;
        }
        return len;
    }
}
