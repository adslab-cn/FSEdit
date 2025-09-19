package fceds.tabs.SubGD;

import java.io.Serializable;

public class SingleProof_subGD implements Serializable {
    private transient Vector c;
    private transient Vector d;
    private transient Vector theta; //in subGD,only one element here
    byte[][] thetaByte;

    public SingleProof_subGD(Vector theta,Vector c,Vector d){
        this.c = c;
//        if(this.c!=null){
//            this.dByte = new byte[this.d.getLength()][];
//            for(int i=0;i<this.d.getLength();i++){
//                this.dByte[i] = this.d.get(i).toBytes();
//            }
//        }
        this.d = d;
//        if(this.d!=null){
//            this.dByte = new byte[this.d.getLength()][];
//            for(int i=0;i<this.d.getLength();i++){
//                this.dByte[i] = this.d.get(i).toBytes();
//            }
//        }
        this.theta = theta;
        this.thetaByte = new byte[this.theta.getLength()][];
        for(int i=0;i<this.theta.getLength();i++){
            this.thetaByte[i] = this.theta.get(i).toBytes();
        }
    }

    public Vector getTheta() {
        return theta;
    }

    public Vector getC() {
        return c;
    }

    public Vector getD() {
        return d;
    }
}
