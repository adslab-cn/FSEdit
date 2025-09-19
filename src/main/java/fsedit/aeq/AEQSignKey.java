package fsedit.aeq;

import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;

@Getter
@Setter
public class AEQSignKey implements Serializable {
    transient Element[] zi_hat;
    byte[][] byteZi_hat;
    transient Element g_hat;
    byte[] byteG_hat;
    transient Element h_hat;
    byte[] byteH_hat;
    public AEQSignKey(Element[] zi_hat, Element g_hat, Element h_hat){
        this.zi_hat = zi_hat;
        this.byteZi_hat = new byte[this.zi_hat.length][];
        for(int i=0;i<this.byteZi_hat.length;i++){
            this.byteZi_hat[i] =this.zi_hat[i].toBytes();
        }
        this.g_hat = g_hat;
        this.byteG_hat = this.g_hat.toBytes();
        this.h_hat = h_hat;
        this.byteH_hat = this.h_hat.toBytes();
    }

    public int getLen(){
        int len=0;
        for (int i=0;i<byteZi_hat.length;i++){
            len+=byteZi_hat[i].length;
        }
        len+=byteG_hat.length;
        len+=byteH_hat.length;
        return len;
    }

}
