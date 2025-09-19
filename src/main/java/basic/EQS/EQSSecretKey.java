package basic.EQS;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.bouncycastle.crypto.CipherParameters;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.util.ArrayList;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class EQSSecretKey implements Serializable {
    private transient Element x;
    byte[] byteX;
    private transient ArrayList<Element> xi;
    byte[][] byteXi;
    public void setX( Element x){
        this.x = x;
        this.byteX =  this.x.toBytes();
    }
    public void setXi(ArrayList<Element> xi){
        this.xi = xi;
        this.byteXi = new byte[this.xi.size()][];
        for(int i=0;i<this.xi.size();i++){
            byteXi[i] = this.xi.get(i).toBytes();
        }
    }
    public int getLen(){
        int len =byteX.length;
        for(int i=0;i<byteXi.length;i++){
            len+=byteXi[i].length;
        }
        return len;
    }
}
